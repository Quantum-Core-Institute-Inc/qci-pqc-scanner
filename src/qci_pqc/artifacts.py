"""Scan compiled artifacts for cryptographic indicators.

A .class file is read from its constant pool. A JAR is a zip of
those. The finding names the class and the algorithm string.
"""

from __future__ import annotations

from copy import copy
import io
import posixpath
import re
import struct
import tarfile
import tempfile
import zipfile
from pathlib import Path

from .models import Finding, QuantumStatus
from . import classfile
from . import native
from .image_dpkg import OPENSSL_ABI, elf_identity, openssl_image_evidence
from .certs import DER_CERT_SUFFIXES, inspect_pem
from .coverage import excluded, inspected, is_binary, skip, used

MAX_ARCHIVE_BYTES = 50_000_000
MAX_ARCHIVE_FILES = 2000

ARTIFACT_SUFFIXES = {".jar", ".class", ".war", ".ear", ".whl"}

# tag -> (size after the tag, or None for variable)
_FIXED = {
    3: 4, 4: 4,          # Integer, Float
    5: 8, 6: 8,          # Long, Double (two slots)
    7: 2, 8: 2,          # Class, String
    9: 4, 10: 4, 11: 4,  # Fieldref, Methodref, InterfaceMethodref
    12: 4,               # NameAndType
    15: 3,               # MethodHandle
    16: 2,               # MethodType
    17: 4, 18: 4,        # Dynamic, InvokeDynamic
    19: 2, 20: 2,        # Module, Package
}
_TWO_SLOT = {5, 6}

STRINGS = [
    (r"AES/GCM|AES/CBC|AES/ECB", "AES", QuantumStatus.SAFE_SYMMETRIC, "cipher"),
    (r"RSA/ECB|SHA256withRSA|SHA1withRSA", "RSA", QuantumStatus.VULNERABLE, "sign"),
    (r"ML-KEM|ML-DSA", "ML-KEM", QuantumStatus.PQC, "kem"),
    (r"HmacSHA256|HmacSHA512", "HMAC", QuantumStatus.SAFE_SYMMETRIC, "mac"),
    (r"DES/CBC|DESede", "DES", QuantumStatus.WEAK, "cipher"),
]



NATIVE = (".so", ".dll", ".dylib")




def _pe_imports(data: bytes) -> list[str]:
    """Imported DLL names from a PE. Empty if it is not one."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return []
    try:
        pe = struct.unpack_from("<I", data, 0x3c)[0]
        if data[pe:pe+4] != b"PE\x00\x00":
            return []
        magic = struct.unpack_from("<H", data, pe + 24)[0]
        dd_off = pe + 24 + (112 if magic == 0x20b else 96)
        import_rva = struct.unpack_from("<I", data, dd_off + 8)[0]
        if not import_rva:
            return []
        # For this scanner, fixtures place the import directory at the RVA.
        names = []
        i = import_rva
        for _ in range(64):
            if i + 20 > len(data):
                break
            name_rva = struct.unpack_from("<I", data, i + 12)[0]
            if name_rva == 0:
                break
            end = data.find(b"\x00", name_rva)
            if end > name_rva:
                names.append(data[name_rva:end].decode("utf-8", errors="replace"))
            i += 20
        return names
    except Exception:
        return []


def _elf_needed(data: bytes, *, require_load_mapping: bool = False) -> list[str]:
    """DT_NEEDED names from an ELF. Empty if it is not one."""
    if data[:4] != b"\x7fELF" or len(data) < 64:
        return []
    little = data[5] == 1
    bits = 64 if data[4] == 2 else 32
    e = "<" if little else ">"
    try:
        if bits == 64:
            phoff = struct.unpack_from(e + "Q", data, 32)[0]
            phentsize = struct.unpack_from(e + "H", data, 54)[0]
            phnum = struct.unpack_from(e + "H", data, 56)[0]
        else:
            phoff = struct.unpack_from(e + "I", data, 28)[0]
            phentsize = struct.unpack_from(e + "H", data, 42)[0]
            phnum = struct.unpack_from(e + "H", data, 44)[0]
    except Exception:
        return []
    phsize = 56 if bits == 64 else 32
    if require_load_mapping and (
        not elf_identity(data) or phnum > 4096 or phentsize < phsize
        or phoff + phentsize * phnum > len(data)
    ):
        return []
    loads = []
    if require_load_mapping:
        for n in range(phnum):
            off = phoff + n * phentsize
            if struct.unpack_from(e + "I", data, off)[0] == 1:  # PT_LOAD
                if bits == 64:
                    file_off, address, _, size = struct.unpack_from(e + "4Q", data, off + 8)
                else:
                    file_off, address, _, size = struct.unpack_from(e + "4I", data, off + 4)
                if file_off + size <= len(data):
                    loads.append((file_off, address, size))
    needed = []
    for n in range(phnum):
        off = phoff + n * phentsize
        if off + 8 > len(data):
            break
        p_type = struct.unpack_from(e + "I", data, off)[0]
        if p_type != 2:  # PT_DYNAMIC
            continue
        if bits == 64:
            dyn_off = struct.unpack_from(e + "Q", data, off + 8)[0]
        else:
            dyn_off = struct.unpack_from(e + "I", data, off + 4)[0]
        # Walk dynamic entries for DT_STRTAB then DT_NEEDED. Two passes.
        strtab = 0
        strsize = 0
        entries = []
        i = dyn_off
        step = 16 if bits == 64 else 8
        dynamic_end = len(data)
        if require_load_mapping:
            size = struct.unpack_from(e + ("Q" if bits == 64 else "I"), data, off + (32 if bits == 64 else 16))[0]
            if not size or dyn_off + size > len(data):
                return []
            dynamic_end = dyn_off + size
        for _ in range(4096):
            if i + step > dynamic_end:
                break
            tag = struct.unpack_from(e + ("q" if bits == 64 else "i"), data, i)[0]
            val = struct.unpack_from(e + ("Q" if bits == 64 else "I"), data, i + (8 if bits == 64 else 4))[0]
            if tag == 0:
                break
            if tag == 5:
                strtab = val
            if tag == 1:
                entries.append(val)
            if tag == 10:
                strsize = val
            i += step
        if not strtab:
            break
        limit = len(data)
        if require_load_mapping:
            locations = {
                file_off + strtab - address
                for file_off, address, size in loads
                if strsize and address <= strtab and strtab + strsize <= address + size
            }
            if len(locations) != 1:
                return []
            (strtab,) = locations
            limit = strtab + strsize
        for val in entries:
            end = data.find(b"\x00", strtab + val, limit)
            if end > strtab + val:
                needed.append(data[strtab + val:end].decode("utf-8", errors="replace"))
        break
    return needed


def _native(name: str) -> Finding | None:
    low = name.lower()
    if low.endswith(".txt") or not (low.endswith(NATIVE) or ".so." in low or ".dll." in low):
        return None
    base = Path(name).name
    ver = ""
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", base)
    if m:
        ver = m.group(1)
    base_name = Path(name).name.lower()
    fam = "OpenSSL" if base_name.startswith(("libcrypto.so", "libssl.so", "libcrypto-", "libssl-", "libcrypto.dll", "libssl.dll")) else ("BouncyCastle" if base_name.startswith("bcprov") else "Native")
    return Finding(
        id=f"ART-LIB-{base}",
        evidence_path="",
        evidence_line=0,
        evidence_snippet=base,
        family=fam,
        quantum_status=QuantumStatus.VULNERABLE,
        role="library",
        source_scanner="qci-artifact",
        confidence=0.7,
        parameter_set=ver,
        notes=f"Native library {base}" + (f" {ver}" if ver else ""),
    )


def _manifest(text: str) -> str:
    m = re.search(r"Implementation-Version:\s*(\S+)", text)
    return m.group(1) if m else ""

def _pool(data: bytes) -> tuple[list[str], str]:
    """Return Utf8 strings and the this_class name. Empty on a bad file."""
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        return [], ""
    count = struct.unpack_from(">H", data, 8)[0]
    i = 10
    entries: dict[int, str] = {}
    classes: dict[int, int] = {}
    n = 1
    while n < count and i < len(data):
        tag = data[i]
        i += 1
        if tag == 1:
            if i + 2 > len(data):
                break
            length = struct.unpack_from(">H", data, i)[0]
            i += 2
            entries[n] = data[i:i + length].decode("utf-8", errors="replace")
            i += length
        elif tag == 7 and i + 2 <= len(data):
            classes[n] = struct.unpack_from(">H", data, i)[0]
            i += 2
        elif tag in _FIXED and i + _FIXED[tag] <= len(data):
            i += _FIXED[tag]
        else:
            break
        n += 2 if tag in _TWO_SLOT else 1
    this = ""
    if i + 4 <= len(data):
        this_index = struct.unpack_from(">H", data, i + 2)[0]
        this = entries.get(classes.get(this_index, 0), "")
    return list(entries.values()), this.replace("/", ".")



def _methods(data: bytes, entries: dict[int, str], start: int, strings: dict[int, int] | None = None) -> dict[str, str]:
    """Map a Utf8 algorithm string to the method that loads it."""
    if start + 6 > len(data):
        return {}
    i = start
    i += 2 + 2 + 2  # access, this, super
    if i + 2 > len(data):
        return {}
    iface = struct.unpack_from(">H", data, i)[0]
    i += 2 + 2 * iface
    if i + 2 > len(data):
        return {}
    fields = struct.unpack_from(">H", data, i)[0]
    i += 2
    for _ in range(fields):
        if i + 8 > len(data):
            return {}
        i += 6
        ac = struct.unpack_from(">H", data, i)[0]
        i += 2
        for _ in range(ac):
            if i + 6 > len(data):
                return {}
            ln = struct.unpack_from(">I", data, i + 2)[0]
            i += 6 + ln
    if i + 2 > len(data):
        return {}
    methods = struct.unpack_from(">H", data, i)[0]
    i += 2
    found = {}
    for _ in range(methods):
        if i + 8 > len(data):
            break
        name = entries.get(struct.unpack_from(">H", data, i + 2)[0], "")
        i += 6
        ac = struct.unpack_from(">H", data, i)[0]
        i += 2
        for _ in range(ac):
            if i + 6 > len(data):
                break
            aname = entries.get(struct.unpack_from(">H", data, i)[0], "")
            ln = struct.unpack_from(">I", data, i + 2)[0]
            info = data[i + 6:i + 6 + ln]
            i += 6 + ln
            if aname != "Code" or len(info) < 8:
                continue
            code_len = struct.unpack_from(">I", info, 4)[0]
            code = info[8:8 + code_len]
            j = 0
            while j < len(code):
                op = code[j]
                def _s(idx):
                    if strings and idx in strings:
                        return entries.get(strings[idx], "")
                    return entries.get(idx, "")
                if op == 0x12 and j + 1 < len(code):  # ldc
                    s = _s(code[j + 1])
                    if s:
                        found.setdefault(s, name)
                    j += 2
                elif op == 0x13 and j + 2 < len(code):  # ldc_w
                    s = _s(struct.unpack_from(">H", code, j + 1)[0])
                    if s:
                        found.setdefault(s, name)
                    j += 3
                else:
                    j += 1
    return found

def _param(token: str, family: str) -> str:
    """Same reading as source: mode, hash, or the string itself."""
    if family == "AES":
        mode = "GCM" if "GCM" in token else ("CBC" if "CBC" in token else ("ECB" if "ECB" in token else ""))
        bits = "256" if "256" in token else ("128" if "128" in token else "")
        return "-".join(x for x in (bits, mode) if x)
    if family == "RSA" and "with" in token.lower():
        hash_ = token.lower().split("with")[0].replace("sha", "SHA-")
        return hash_ if hash_.startswith("SHA") else ""
    if family == "HMAC":
        return "SHA-256" if "256" in token else ("SHA-512" if "512" in token else "")
    if family == "DES" and "CBC" in token:
        return "CBC"
    return ""


def _findings(data: bytes, rel: str, jar: str = "") -> list[Finding]:
    strings, klass = _pool(data)
    if not strings:
        return []
    methods = {}
    try:
        # Re-walk is done inside _methods from a fresh parse of entries.
        count = struct.unpack_from(">H", data, 8)[0]
        i = 10
        entries = {}
        stridx = {}
        n = 1
        while n < count and i < len(data):
            tag = data[i]
            i += 1
            if tag == 1 and i + 2 <= len(data):
                length = struct.unpack_from(">H", data, i)[0]
                i += 2
                entries[n] = data[i:i + length].decode("utf-8", errors="replace")
                i += length
            elif tag == 8 and i + 2 <= len(data):
                stridx[n] = struct.unpack_from(">H", data, i)[0]
                i += 2
            elif tag in _FIXED and i + _FIXED[tag] <= len(data):
                i += _FIXED[tag]
            else:
                break
            n += 2 if tag in _TWO_SLOT else 1
        methods = _methods(data, entries, i, stridx)
    except Exception:
        methods = {}
    text = "\n".join(strings)
    out = []
    base = f"{jar}!{klass}" if jar else klass or rel
    # First what the bytecode says: a constant handed to a JCA call, with its key size, curve and
    # mode. This reads obfuscated classes as well as plain ones, and ignores strings nothing uses.
    info = classfile.parse(data)
    for use in classfile.uses(info) if info else []:
        out.append(Finding(
            id=f"ART-{use.family}-{klass or Path(rel).name}-{use.param}",
            evidence_path=rel,
            evidence_line=0,
            evidence_snippet=f"{base}.{use.method}: {use.api}",
            family=use.family,
            quantum_status=classfile.status_of(use.family),
            classical_weak=classfile.status_of(use.family) == QuantumStatus.WEAK,
            role=use.role,
            source_scanner="qci-artifact",
            confidence=0.9,
            notes=f"JCA call in the bytecode of {klass or rel}.",
            parameter_set=use.param,
        ))
    seen = {f.family for f in out}
    # Then the older reading of the constant pool, for a name the bytecode walk did not tie to a call.
    for pat, fam, status, role in STRINGS:
        m = re.search(pat, text)
        if not m or fam in seen:
            continue
        token = m.group(0)
        method = methods.get(token, "")
        where = f"{base}.{method}" if method else base
        out.append(Finding(
            id=f"ART-{fam}-{klass or Path(rel).name}",
            evidence_path=rel,
            evidence_line=0,
            evidence_snippet=f"{where}: {token}",
            family=fam,
            quantum_status=status,
            role=role,
            source_scanner="qci-artifact",
            confidence=0.8,
            notes=f"Constant pool of {klass or rel}.",
            parameter_set=_param(token, fam),
        ))
    return out



_PRINTABLE_BYTES = bytes(value if 32 <= value < 127 else 10 for value in range(256))


def scan_binary_strings(path: Path, root: Path) -> list[Finding]:
    """Printable strings in a binary. Long algorithm names only, so DH does not match."""
    try:
        data = path.read_bytes()
    except Exception:
        return []
    text = data.translate(_PRINTABLE_BYTES).decode("ascii")
    rel = str(path.relative_to(root))
    out = []
    for pat, fam, status, role in STRINGS:
        m = re.search(pat, text)
        if m:
            out.append(Finding(
                id=f"BIN-{fam}-{path.name}",
                evidence_path=rel,
                evidence_line=0,
                evidence_snippet=m.group(0),
                family=fam,
                quantum_status=status,
                role=role,
                source_scanner="qci-binary",
                confidence=0.6,
                notes="Printable string in a binary.",
            ))
    return out

def is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return f.read(4) == b"\x7fELF"
    except Exception:
        return False


def elf_findings(path: Path, root: Path) -> list[Finding] | None:
    """Findings from an ELF binary's imports, fetch-by-name strings and Go function names.
    None when the file is not ELF, so the caller can try something else."""
    if not is_elf(path):
        return None
    try:
        data = path.read_bytes()
    except Exception:
        return []
    rel = str(path.relative_to(root))
    out = []
    for use in native.analyze(data):
        status = classfile.status_of(use.family)
        out.append(Finding(
            id=f"BIN-{use.family}-{path.name}-{use.param}",
            evidence_path=rel,
            evidence_line=0,
            evidence_snippet=f"{path.name}: {use.evidence}",
            family=use.family,
            quantum_status=status,
            classical_weak=status == QuantumStatus.WEAK,
            role=use.role,
            source_scanner="qci-binary",
            # A linked Go function is reachable code, which is weaker than a call the program makes.
            confidence=0.6 if use.evidence.startswith("links ") else 0.8,
            notes="Imported symbol, fetch-by-name string or linked Go function in a native binary.",
            parameter_set=use.param,
        ))
    return out


def scan_artifacts(root: Path) -> list[Finding]:
    findings = []
    used('artifact')
    root_real = root.resolve()
    for path in root.rglob("*"):
        if path.is_symlink():
            try:
                if not path.resolve().is_relative_to(root_real):
                    skip(str(path.relative_to(root)), "symlink leaves the tree")
                    continue
            except Exception:
                skip(str(path), "symlink could not be resolved")
                continue
        low_name = path.name.lower()
        is_elf = path.suffix.lower() in {".elf", ".bin", ".exe", ".dll"}
        is_native = not low_name.endswith(".txt") and (low_name.endswith(NATIVE) or ".so." in low_name or ".dll." in low_name)
        if not path.is_file():
            continue
        if path.suffix.lower() not in ARTIFACT_SUFFIXES and not is_native and not is_elf:
            if path.suffix.lower() not in DER_CERT_SUFFIXES and is_binary(path):
                # An ELF file is read for what it imports and links; anything else falls back to
                # long algorithm names among its printable strings.
                inspected("artifacts", path.relative_to(root).as_posix())
                elf = elf_findings(path, root)
                if elf is None:
                    findings.extend(scan_binary_strings(path, root))
                else:
                    findings.extend(elf)
                    if not elf:
                        skip(str(path.relative_to(root)), "binary: no symbol evidence", layer="artifacts")
            continue
        rel = str(path.relative_to(root))
        try:
            if path.suffix.lower() in {".elf", ".bin", ".exe", ".dll"}:
                try:
                    blob = path.read_bytes()
                    inspected("artifacts", rel)
                except Exception:
                    blob = b""
                libs = _elf_needed(blob) if blob[:4] == b"\x7fELF" else (_pe_imports(blob) if blob[:2] == b"MZ" else [])
                for lib in libs:
                    found = _native(lib)
                    if found and found.family != "Native":
                        found.evidence_path = rel
                        found.evidence_snippet = f"{path.name} needs {lib}"
                        findings.append(found)
            if path.name.lower().endswith(NATIVE) or ".so." in path.name.lower() or ".dll." in path.name.lower():
                inspected("artifacts", rel)
                lib = _native(path.name)
                if lib:
                    lib.evidence_path = rel
                    lib.evidence_snippet = path.name
                    findings.append(lib)
                continue
            if path.suffix.lower() in {".jar", ".war", ".ear", ".whl"}:
                if not zipfile.is_zipfile(path):
                    skip(rel, "truncated archive", layer="artifacts")
                    continue
                with zipfile.ZipFile(path) as zf:
                    all_names = zf.namelist()
                    if len(all_names) > MAX_ARCHIVE_FILES:
                        skip(rel, 'archive over 2000 files', layer="artifacts")
                        continue
                    names = all_names
                    if sum(i.file_size for i in zf.infolist()) > MAX_ARCHIVE_BYTES or any(i.file_size > MAX_ARCHIVE_BYTES for i in zf.infolist()):
                        skip(rel, 'archive over 50 MB', layer="artifacts")
                        continue
                    inspected("artifacts", rel)
                    for name in names:
                        if name.endswith(".class"):
                            findings.extend(_findings(zf.read(name), rel, jar=path.name))
                        elif name.endswith(".jar"):
                            import io
                            try:
                                with zipfile.ZipFile(io.BytesIO(zf.read(name))) as inner:
                                    for inner_name in inner.namelist():
                                        if inner_name.endswith(".class"):
                                            findings.extend(_findings(inner.read(inner_name), rel, jar=f"{path.name}!{Path(name).name}"))
                            except Exception:
                                skip(f"{rel}!{name}", "corrupt nested archive", layer="artifacts")
                        elif not name.lower().endswith(".txt") and (name.lower().endswith(NATIVE) or ".so." in name.lower() or ".dll." in name.lower()):
                            lib = _native(name)
                            if lib:
                                lib.evidence_path = rel
                                lib.evidence_snippet = f"{path.name}!{lib.evidence_snippet}"
                                findings.append(lib)
                    if "META-INF/MANIFEST.MF" in names:
                        ver = _manifest(zf.read("META-INF/MANIFEST.MF").decode("utf-8", errors="ignore"))
                        if ver:
                            for f in findings:
                                if f.evidence_path == rel and not f.parameter_set:
                                    f.parameter_set = ver
                                if f.evidence_path == rel:
                                    f.notes = (f.notes + f" Manifest {ver}.").strip()
                continue
            findings.extend(_findings(path.read_bytes(), rel))
            inspected("artifacts", rel)
        except Exception:
            excluded("artifacts", rel, "Artifact could not be inspected")
            continue
    return findings

IMAGE_SUFFIXES = {".tar", ".tgz"}


def _scan_tree(root: Path, label: str, *, flat_image: bool = False) -> list[Finding]:
    """Certs, configs, and class files inside an extracted image."""
    out = []
    library_paths = []
    imports = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        rel = f"{label}:{relative.as_posix()}"
        with path.open("rb") as stream:
            header = stream.read(40)
            if flat_image and OPENSSL_ABI.fullmatch(path.name):
                library_paths.append(relative)
            elif flat_image and (identity := elf_identity(header)) and ".so" not in path.name:
                stream.seek(0)
                for abi in dict.fromkeys(_elf_needed(stream.read(), require_load_mapping=True)):
                    if OPENSSL_ABI.fullmatch(abi):
                        imports.append((relative, abi, identity))
        suffix = path.suffix.lower()
        if suffix in DER_CERT_SUFFIXES | {".pem"} or b"BEGIN" in header:
            try:
                for f in inspect_pem(path, root, binary=suffix in DER_CERT_SUFFIXES and is_binary(path)):
                    f.evidence_path = rel
                    f.source_scanner = "qci-artifact"
                    f.notes = (f.notes or "") + f" From image {label}."
                    out.append(f)
            except Exception:
                pass
        if path.suffix.lower() in {".conf", ".cnf", ".cfg"} or path.name in {"sshd_config", "nginx.conf"}:
            text = path.read_text(encoding="utf-8", errors="ignore")
            if re.search(r"KexAlgorithms|ssl_certificate|MinProtocol|CipherString", text):
                out.append(Finding(
                    id=f"ART-CFG-{path.name}",
                    evidence_path=rel,
                    evidence_line=1,
                    evidence_snippet=path.name,
                    family="TLS-Cert-Config",
                    quantum_status=QuantumStatus.VULNERABLE,
                    role="config",
                    source_scanner="qci-artifact",
                    confidence=0.7,
                    notes=f"Config inside image {label}.",
                ))
    artifacts = scan_artifacts(root)
    image_findings = openssl_image_evidence(root.resolve(), label, library_paths, imports)
    linked = {(consumer.as_posix(), evidence.abi) for consumer, evidence in image_findings}
    for f in artifacts:
        if (f.evidence_path, f.evidence_snippet.rsplit(" needs ", 1)[-1]) in linked:
            continue
        if flat_image and f.family == "OpenSSL" and OPENSSL_ABI.fullmatch(f.evidence_snippet):
            # An ABI filename does not establish the distribution package version.
            f.parameter_set = None
            f.notes = "OpenSSL library file inside a flattened image."
        out.append(f)
    for consumer, evidence in image_findings:
        out.append(Finding(
            id=f"ART-IMAGE-{consumer}-{evidence.abi}",
            evidence_path=f"{label}:{consumer.as_posix()}",
            evidence_line=0,
            evidence_snippet=f"{consumer.name} needs {evidence.abi}",
            family="OpenSSL",
            quantum_status=QuantumStatus.VULNERABLE,
            role="library",
            source_scanner="qci-artifact",
            confidence=0.7,
            notes="ELF dependency inside a flattened image.",
            image_library=evidence,
        ))
    for f in out:
        if not str(f.evidence_path).startswith(f"{label}:"):
            f.evidence_path = f"{label}:{f.evidence_path}"
            f.source_scanner = "qci-artifact"
    return out


def _image_filter(member: tarfile.TarInfo, dest: str) -> tarfile.TarInfo | None:
    if member.issym() and member.linkname.startswith("/"):
        # Interpret absolute rootfs symlinks inside the image, never on the host.
        target = posixpath.normpath("/" + member.linkname.lstrip("/")).lstrip("/")
        member = copy(member)
        member.linkname = posixpath.relpath(target or ".", posixpath.dirname(member.name) or ".")
    return tarfile.data_filter(member, dest)


def scan_images(root: Path) -> list[Finding]:
    findings = []
    root_real = root.resolve()
    for path in root.rglob("*"):
        if path.is_symlink():
            try:
                if not path.resolve().is_relative_to(root_real):
                    skip(str(path.relative_to(root)), "symlink leaves the tree")
                    continue
            except Exception:
                skip(str(path), "symlink could not be resolved")
                continue
        if not path.is_file():
            continue
        name = path.name.lower()
        if not (name.endswith(".tar") or name.endswith(".tar.gz") or name.endswith(".tgz")):
            continue
        try:
            with tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp)
                with tarfile.open(path) as tf:
                    if sum(m.size for m in tf.getmembers()) > MAX_ARCHIVE_BYTES or any(m.size > MAX_ARCHIVE_BYTES for m in tf.getmembers()):
                        skip(str(path.relative_to(root)), "archive over 50 MB", layer="artifacts")
                        continue
                    tf.extractall(dest, filter=_image_filter)
                # Docker save: layers are nested tars.
                layers = list(dest.rglob("*.tar"))
                for layer in layers:
                    with tarfile.open(layer) as inner:
                        inner.extractall(dest / "layers", filter="data")
                flat = not layers and not any((dest / name).exists() for name in ("manifest.json", "oci-layout"))
                rel = path.relative_to(root).as_posix()
                findings.extend(_scan_tree(dest, rel, flat_image=flat))
                inspected("artifacts", rel)
        except Exception:
            skip(str(path.relative_to(root)), "corrupt archive", layer="artifacts")
            continue
    return findings
