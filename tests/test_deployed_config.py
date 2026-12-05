from qci_pqc.scanner import scan_path

def test_nginx_old_tls(tmp_path):
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n")
    hits = [h for h in scan_path(tmp_path) if "TLS" in h.family]
    assert hits

def test_haproxy_weak_cipher(tmp_path):
    (tmp_path / "haproxy.cfg").write_text("ssl-default-bind-ciphers 3DES\n")
    hits = [h for h in scan_path(tmp_path) if h.family == "Weak-Cipher"]
    assert hits
