from qci_pqc.scanner import scan_path

def test_tls13_is_not_tls10(tmp_path):
    (tmp_path / "n.conf").write_text("ssl_protocols TLSv1.3;\n")
    fams = {h.family for h in scan_path(tmp_path)}
    assert "TLS-1.0" not in fams

def test_certificate_is_not_a_private_key(tmp_path):
    (tmp_path / "c.pem").write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    fams = {h.family for h in scan_path(tmp_path)}
    assert "Private-Key" not in fams
