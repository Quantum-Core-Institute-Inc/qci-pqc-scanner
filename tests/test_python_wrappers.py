from qci_pqc.graph import link
from qci_pqc.scanner import scan_path


WRAPPER = """\
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as Cipher

def seal(key, nonce, payload):
    return Cipher(key).encrypt(nonce, payload, None)
"""

CALLER = """\
from shared.sealing import seal as protect

def run(key, nonce, payload):
    return protect(key, nonce, payload)
"""


def write(root, relative, source):
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")


def test_shared_wrapper_uses_each_callers_dependency(tmp_path):
    write(tmp_path, "shared/sealing.py", WRAPPER)
    for app, version in [("billing", "42.0.8"), ("auth", "48.0.0"), ("range", ">=42")]:
        specifier = version if version.startswith(">") else f"=={version}"
        write(tmp_path, f"services/{app}/requirements.txt", "cryptography" + specifier)
        write(tmp_path, f"services/{app}/app.py", CALLER)

    findings = [f for f in scan_path(tmp_path) if f.python_wrapper]
    rows = {row["app_path"]: row for row in link(findings, tmp_path)}
    assert len(findings) == len(rows) == 3
    assert rows["services/billing"]["library_attribution"]["version"] == "42.0.8"
    assert rows["services/auth"]["library_attribution"]["version"] == "48.0.0"
    assert rows["services/range"]["library_attribution"]["version"] is None
    for finding in findings:
        evidence = finding.python_wrapper
        assert (finding.evidence_line, finding.family, finding.parameter_set) == (4, "AES", "GCM")
        assert (evidence.implementation_path, evidence.implementation_line) == ("shared/sealing.py", 4)
        assert (evidence.wrapper_import_line, evidence.provider_import_line) == (1, 1)


def test_unresolved_wrapper_calls_do_not_claim_a_provider(tmp_path):
    write(tmp_path, "shared/sealing.py", WRAPPER)
    write(tmp_path, "shared/dispatch.py", WRAPPER.replace(
        "    return Cipher(key)", "    if not key:\n        return other_provider(payload)\n    return Cipher(key)"
    ))
    write(tmp_path, "app/dispatch.py", CALLER.replace("shared.sealing", "shared.dispatch"))
    write(tmp_path, "app/dynamic.py", "import sys\nsys.path.insert(0, path)\n" + CALLER)
    write(tmp_path, "app/shadow.py", CALLER + "\nprotect = another_provider\n")
    write(tmp_path, "duplicate/app.py", CALLER)
    write(tmp_path, "duplicate/shared/sealing.py", WRAPPER)

    assert not [f for f in scan_path(tmp_path) if f.python_wrapper]
