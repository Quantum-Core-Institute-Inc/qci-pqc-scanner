"""Real X.509 certificate parsing (optional cryptography dependency)."""

from pathlib import Path

from .coverage import excluded, inspected, skip, used
from .models import CertificateEvidence, Finding, QuantumStatus

try:
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


DER_CERT_SUFFIXES = {".der", ".cer", ".crt"}
_ML_DSA_BY_OID = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
_NIST_CURVES = {"secp256r1": "P-256", "prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def _curve_label(key) -> str:
    name = getattr(getattr(key, "curve", None), "name", "") or ""
    return _NIST_CURVES.get(name, name)



def inspect_k8s_tls(path: Path, root: Path) -> list[Finding]:
    """Decode tls.crt from a Kubernetes TLS secret and parse the certificate."""
    import base64
    import re
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return []
    if "kubernetes.io/tls" not in text:
        return []
    m = re.search(r"tls\.crt:\s*(\S+)", text)
    if not m:
        return []
    try:
        pem = base64.b64decode(m.group(1))
    except Exception:
        return []
    if b"BEGIN CERTIFICATE" not in pem:
        return []
    rel = str(path.relative_to(root))
    if not HAS_CRYPTO:
        excluded("certificates_keys", rel, "cryptography not installed; embedded certificate not parsed")
        return []
    inspected("certificates_keys", rel)
    return _parse_certs(pem, rel)


def inspect_pem(path: Path, root: Path, *, binary: bool = False) -> list[Finding]:
    """Inspect PEM material or DER at a certificate path."""
    rel = str(path.relative_to(root))
    findings = []
    try:
        data = path.read_bytes()
    except OSError:
        if binary or path.suffix.lower() == ".der":
            skip(rel, "certificate file could not be read", layer="certificates_keys")
        return findings

    suffix = path.suffix.lower()
    pem_cert = b"-----BEGIN CERTIFICATE-----" in data
    # A DER certificate begins with an ASN.1 SEQUENCE.
    der_candidate = suffix == ".der" or (suffix in DER_CERT_SUFFIXES and data.startswith(b"\x30"))
    if binary or (der_candidate and not pem_cert):
        return _parse_der_cert(data, rel)

    inspected("certificates_keys", rel)
    text = data.decode("utf-8", errors="ignore")
    if not HAS_CRYPTO and "BEGIN CERTIFICATE" in text:
        skip(rel, "cryptography not installed; certificate not parsed", layer="certificates_keys")

    if HAS_CRYPTO and pem_cert:
        findings.extend(_parse_certs(data, rel))
    elif "BEGIN CERTIFICATE" in text:
        findings.append(_basic_cert(rel))

    if "BEGIN RSA PRIVATE KEY" in text or "BEGIN RSA PUBLIC KEY" in text:
        findings.append(_key_finding(rel, "RSA", "PEM contains RSA key"))
    if "BEGIN EC PRIVATE KEY" in text or "BEGIN EC PUBLIC KEY" in text:
        findings.append(_key_finding(rel, "ECDSA", "PEM contains EC key"))
    if HAS_CRYPTO and ("BEGIN PRIVATE KEY" in text or "BEGIN PUBLIC KEY" in text):
        parsed = _parse_pkcs8(data, rel)
        if parsed:
            findings.append(parsed)

    return findings


def _parse_der_cert(data: bytes, rel: str) -> list[Finding]:
    if not HAS_CRYPTO:
        skip(rel, "cryptography not installed; DER certificate not parsed", layer="certificates_keys")
        return []
    try:
        findings = _from_cert(x509.load_der_x509_certificate(data), rel)
    except ValueError:
        skip(rel, "invalid or unsupported DER certificate", layer="certificates_keys")
        return []
    inspected("certificates_keys", rel)
    used("x509")
    return findings


def _parse_certs(data: bytes, rel: str) -> list[Finding]:
    findings = []
    try:
        for cert in x509.load_pem_x509_certificates(data):
            findings.extend(_from_cert(cert, rel))
    except Exception:
        # Fallback: try single cert
        try:
            cert = x509.load_pem_x509_certificate(data)
            findings.extend(_from_cert(cert, rel))
        except Exception:
            excluded("certificates_keys", rel, "PEM recognized but X.509 fields could not be parsed")
            findings.append(_basic_cert(rel))
    return findings


def _subject_key_use(cert, family: str) -> tuple[str, tuple[str, ...]]:
    if family in _ML_DSA_BY_OID.values() or family == "Ed25519":
        return "signature", ("verify",)
    if family not in {"RSA", "ECDSA"}:
        return "unknown", ("unknown",)
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
        usage = None
    if usage is not None:
        if usage.digital_signature or usage.content_commitment or usage.key_cert_sign or usage.crl_sign:
            return "signature", ("verify",)
        if usage.key_agreement and family == "ECDSA":
            return "key-agree", ("keyderive",)
        if family == "RSA" and (usage.key_encipherment or usage.data_encipherment):
            return "pke", ("encrypt",)
    if cert.subject == cert.issuer:
        try:
            cert.verify_directly_issued_by(cert)
        except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
            pass
        else:
            return "signature", ("verify",)
    return "unknown", ("unknown",)


def _from_cert(cert, rel: str) -> list[Finding]:
    public_oid = getattr(cert, "public_key_algorithm_oid", None)
    public_oid_value = public_oid.dotted_string if public_oid else ""
    pqc_key_family = _ML_DSA_BY_OID.get(public_oid_value)
    pub = None
    if not pqc_key_family:
        try:
            pub = cert.public_key()
        except (UnsupportedAlgorithm, ValueError):
            pass

    signature_oid = cert.signature_algorithm_oid
    sig_oid = signature_oid.dotted_string
    pqc_signature_family = _ML_DSA_BY_OID.get(sig_oid)
    unsupported_signature = False
    sig_name = pqc_signature_family or "unknown"
    if not pqc_signature_family:
        try:
            signature_hash = cert.signature_hash_algorithm
            if signature_hash:
                sig_name = signature_hash.name
        except UnsupportedAlgorithm:
            unsupported_signature = True

    if pqc_key_family:
        family = pqc_key_family
        status = QuantumStatus.PQC
        note = f"{family} certificate; OID {public_oid_value}"
        rec = "ML-DSA certificate. Confirm parameter set meets policy."
    elif isinstance(pub, rsa.RSAPublicKey):
        family = "RSA"
        status = QuantumStatus.VULNERABLE
        key_bits = pub.key_size
        note = f"RSA-{key_bits} certificate; signature {sig_name} ({sig_oid})"
        rec = "Migrate signature to ML-DSA (FIPS 204). Prefer ML-DSA-65 or higher."
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        family = "ECDSA"
        status = QuantumStatus.VULNERABLE
        curve = pub.curve.name
        note = f"ECDSA ({curve}) certificate; signature {sig_name}"
        rec = "Migrate to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        family = "Ed25519"
        status = QuantumStatus.VULNERABLE
        note = f"Ed25519 certificate; signature {sig_name}"
        rec = "Ed25519 is quantum-vulnerable. Migrate to ML-DSA or SLH-DSA."
    else:
        family = "X509-Cert"
        status = QuantumStatus.UNKNOWN
        note = f"Certificate; signature {sig_name} ({sig_oid})"
        rec = "Inspect public-key algorithm and plan PQC migration."

    not_after = cert.not_valid_after_utc.date().isoformat()
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    sig = pqc_signature_family or getattr(signature_oid, "_name", sig_name)
    if sig == "Unknown OID":
        sig = sig_oid
    key_primitive, key_functions = _subject_key_use(cert, family)
    signature_name = f"{sig_name}withRSA-PSS" if sig_oid == "1.2.840.113549.1.1.10" and sig_name != "unknown" else sig
    certificate = CertificateEvidence(
        fingerprint=cert.fingerprint(hashes.SHA256()).hex(),
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
        public_key_oid=public_oid_value,
        key_primitive=key_primitive,
        key_functions=key_functions,
        signature_name=signature_name,
        signature_oid=sig_oid,
    )

    key = Finding(
        id=f"CERT-{rel}",
        evidence_path=rel,
        evidence_line=1,
        evidence_snippet=f"{family} cert exp={not_after}",
        family=family,
        quantum_status=status,
        role="cert",
        source_scanner="qci-x509",
        confidence=0.95,
        notes=f"{note}; subject={subject}; notAfter={not_after}; signature={sig}",
        recommendation=rec,
        parameter_set=(
            _curve_label(pub) or (
                f"{family}-{getattr(pub, 'key_size', '')}" if getattr(pub, "key_size", None) else family
            )
        ),
        subject=subject,
        not_after=not_after,
        curve=getattr(getattr(pub, "curve", None), "name", "") or "",
        issuer=issuer,
        certificate=certificate,
        certificate_role="subject-key",
    )
    sig_fam = sig or sig_name
    low = sig_fam.lower()
    if "sha384" in low or "sha-384" in low:
        sig_fam = "SHA-384"
    elif "sha256" in low:
        sig_fam = "SHA-256"
    elif "sha1" in low or "sha-1" in low:
        sig_fam = "SHA-1"
    elif "sha512" in low:
        sig_fam = "SHA-512"
    if pqc_signature_family:
        sig_status = QuantumStatus.PQC
    elif unsupported_signature:
        sig_status = QuantumStatus.UNKNOWN
    else:
        sig_status = QuantumStatus.VULNERABLE
    signature = Finding(
        id=f"CERTSIG-{rel}",
        evidence_path=rel,
        evidence_line=1,
        evidence_snippet=f"signature {sig_fam}",
        family=sig_fam,
        quantum_status=sig_status,
        role="sign",
        source_scanner="qci-x509",
        confidence=0.9,
        notes=f"Certificate signature algorithm {sig_fam}",
        parameter_set=sig_fam,
        certificate=certificate,
        certificate_role="signature",
    )
    out = [key, signature]
    # A signature that names a key algorithm as well as a hash: emit both.
    key_alg = ""
    if "rsa" in low:
        key_alg = "RSA"
    elif "ecdsa" in low:
        key_alg = "ECDSA"
    elif "dsa" in low and "ecdsa" not in low and "mldsa" not in low and "ml-dsa" not in low:
        key_alg = "DSA"
    # Only when the public key is post-quantum and the signature is classical.
    # A classical certificate already reports its key. Emitting it again is a false positive.
    pqc_key = family in {"ML-DSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA", "FN-DSA", "LMS", "XMSS"}
    if key_alg and pqc_key and key_alg != family:
        out.append(Finding(
            id=f"CERTSIGKEY-{rel}",
            evidence_path=rel,
            evidence_line=1,
            evidence_snippet=f"signature key {key_alg}",
            family=key_alg,
            quantum_status=QuantumStatus.VULNERABLE,
            role="sign",
            source_scanner="qci-x509",
            confidence=0.9,
            notes=f"Certificate signature uses {key_alg}",
            parameter_set=key_alg,
            certificate=certificate,
            certificate_role="issuer-key",
        ))
    return out


def _basic_cert(rel: str) -> Finding:
    return Finding(
        id=f"CERT-{rel}",
        evidence_path=rel,
        evidence_line=1,
        evidence_snippet="X.509 certificate",
        family="X509-Cert",
        quantum_status=QuantumStatus.UNKNOWN,
        role="cert",
        source_scanner="qci-cert",
        confidence=0.7,
        notes="Certificate present (cryptography library not available for full parse)",
        recommendation="Install cryptography and re-scan for algorithm/key size",
    )


def _key_finding(rel: str, family: str, note: str) -> Finding:
    return Finding(
        id=f"KEY-{rel}-{family}",
        evidence_path=rel,
        evidence_line=1,
        evidence_snippet=f"{family} key material",
        family=family,
        quantum_status=QuantumStatus.VULNERABLE,
        role="key",
        source_scanner="qci-cert",
        confidence=0.95,
        notes=note,
    )


# SPKI OIDs the cryptography library does not load. LMS and XMSS public keys are
# SubjectPublicKeyInfo with only the OID; load_pem_public_key raises on them.
_SPKI_OID_FAMILY = {
    "1.2.840.113549.1.9.16.3.17": "LMS",   # HSS/LMS (RFC 8708)
    "1.3.6.1.5.5.7.6.34": "XMSS",          # XMSS (RFC 8708)
    "0.4.0.127.0.15.1.1.13.0": "XMSS",     # XMSS (BSI)
}


def _spki_oid(data: bytes) -> str | None:
    """The algorithm OID of a PEM SubjectPublicKeyInfo, or None."""
    import base64
    import re
    m = re.search(rb"-----BEGIN PUBLIC KEY-----\s*(.+?)\s*-----END PUBLIC KEY-----", data, re.S)
    if not m:
        return None
    try:
        der = base64.b64decode(re.sub(rb"\s", b"", m.group(1)))
    except Exception:
        return None
    # SEQUENCE { SEQUENCE { OID ... } BIT STRING }
    if len(der) < 4 or der[0] != 0x30:
        return None
    i = 2
    if der[1] & 0x80:
        i = 2 + (der[1] & 0x7f)
    if i >= len(der) or der[i] != 0x30:
        return None
    i += 2
    if der[i - 1] & 0x80:
        i += der[i - 1] & 0x7f
    if i >= len(der) or der[i] != 0x06:
        return None
    n = der[i + 1]
    raw = der[i + 2:i + 2 + n]
    # Decode OID
    if not raw:
        return None
    parts = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7f)
        if not (b & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _parse_pkcs8(data: bytes, rel: str):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
    key = None
    try:
        key = load_pem_private_key(data, password=None)
    except Exception:
        try:
            key = load_pem_public_key(data)
        except Exception:
            oid = _spki_oid(data)
            family = _SPKI_OID_FAMILY.get(oid) if oid else None
            if not family:
                return None
            return Finding(
                id=f"KEY-{rel}-{family}",
                evidence_path=rel,
                evidence_line=1,
                evidence_snippet=f"{family} SPKI OID {oid}",
                family=family,
                quantum_status=QuantumStatus.PQC,
                role="key",
                source_scanner="qci-x509",
                confidence=0.95,
                notes=f"SubjectPublicKeyInfo OID {oid} ({family})",
                parameter_set="",
            )
    name = type(key).__name__.upper()
    if "MLDSA44" in name or "ML-DSA-44" in name:
        family, status = "ML-DSA-44", QuantumStatus.PQC
    elif "MLDSA65" in name:
        family, status = "ML-DSA-65", QuantumStatus.PQC
    elif "MLDSA87" in name:
        family, status = "ML-DSA-87", QuantumStatus.PQC
    elif "MLKEM512" in name:
        family, status = "ML-KEM-512", QuantumStatus.PQC
    elif "MLKEM768" in name:
        family, status = "ML-KEM-768", QuantumStatus.PQC
    elif "MLKEM1024" in name:
        family, status = "ML-KEM-1024", QuantumStatus.PQC
    elif "RSA" in name:
        family, status = "RSA", QuantumStatus.VULNERABLE
    elif "EC" in name or "ELLIPTIC" in name:
        family, status = "ECDSA", QuantumStatus.VULNERABLE
    else:
        family, status = "PKCS8", QuantumStatus.UNKNOWN
    return Finding(
        id=f"KEY-{rel}-{family}",
        evidence_path=rel,
        evidence_line=1,
        evidence_snippet=f"{family} PKCS#8",
        family=family,
        quantum_status=status,
        role="key",
        source_scanner="qci-x509",
        confidence=0.95,
        notes=f"Parsed PKCS#8/SPKI key type {name}",
        parameter_set=_curve_label(key) or str(getattr(key, "key_size", "") or ""),
    )
