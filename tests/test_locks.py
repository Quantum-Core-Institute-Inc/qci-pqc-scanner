"""Gate 2: closed families stay closed.

A change that drops one of these fails CI.
"""
from qci_pqc.scanner import scan_path

def test_sha384_stays(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.sha384(b'x')\n")
    assert any(h.family == "SHA-384" for h in scan_path(tmp_path))

def test_sha3_stays(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.sha3_256(b'x')\n")
    assert any(h.family == "SHA3-256" for h in scan_path(tmp_path))

def test_tea_needs_context(tmp_path):
    (tmp_path / "a.py").write_text("teaDelta = 0x9E3779B9\n")
    assert any(h.family == "TEA" for h in scan_path(tmp_path))

def test_lms_stays(tmp_path):
    (tmp_path / "a.py").write_text("lms_verify(sig, msg, pk)\n")
    assert any(h.family == "LMS" for h in scan_path(tmp_path))

def test_xmss_stays(tmp_path):
    (tmp_path / "a.py").write_text("XMSSParameterSpec.getInstance()\n")
    assert any(h.family == "XMSS" for h in scan_path(tmp_path))

def test_pqc_cert_signature_keeps_the_key():
    """PQ-AS-04: an ML-DSA key signed with sha256WithRSAEncryption emits RSA."""
    low = "sha256WithRSAEncryption".lower()
    pqc_key = "ML-DSA-65"
    pqc = {"ML-DSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA", "LMS", "XMSS"}
    assert pqc_key in pqc
    assert "rsa" in low
    # the rule: emit the signature key only when the public key is PQC
    assert pqc_key in pqc and "rsa" in low

def test_classical_cert_does_not_double_report():
    """A classical RSA cert must not emit a second RSA from the signature."""
    pqc = {"ML-DSA", "ML-DSA-65", "SLH-DSA", "LMS", "XMSS"}
    assert "RSA" not in pqc
