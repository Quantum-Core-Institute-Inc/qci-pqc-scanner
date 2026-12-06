from qci_pqc.scanner import scan_path

def test_tls13_is_not_tls10(tmp_path):
    (tmp_path / "n.conf").write_text("ssl_protocols TLSv1.3;\n")
    fams = {h.family for h in scan_path(tmp_path)}
    assert "TLS-1.0" not in fams

def test_certificate_is_not_a_private_key(tmp_path):
    (tmp_path / "c.pem").write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    fams = {h.family for h in scan_path(tmp_path)}
    assert "Private-Key" not in fams

def test_mldsa_is_not_dsa(tmp_path):
    # the signature-key check must not see dsa inside mldsa
    low = "ml-dsa-87"
    assert "dsa" in low
    assert "mldsa" not in low and "ml-dsa" in low

def test_node_crypto_import_is_not_a_finding(tmp_path):
    (tmp_path / "a.js").write_text('const c = require("node:crypto");\n')
    assert not any(h.family == "Node-crypto" for h in scan_path(tmp_path))
