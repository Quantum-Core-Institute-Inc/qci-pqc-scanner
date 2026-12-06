import json

from click.testing import CliRunner

from qci_pqc.cli import cli
from qci_pqc.dedupe import deduplicate
from qci_pqc.models import QuantumStatus
from qci_pqc.scanner import scan_path


def test_go_tls_curve_preferences_report_explicit_group_sites(tmp_path):
    (tmp_path / "server.go").write_text(
        'package main\n'
        'import (\n    transport "crypto/tls"\n)\n'
        'var config = &transport.Config{\n'
        '    CurvePreferences: []transport.CurveID{\n'
        '        transport.X25519MLKEM768, // transport.SecP256r1MLKEM768\n'
        '        transport.X25519,\n'
        '    },\n'
        '}\n'
    )

    groups = {
        (f.family, f.evidence_line, f.quantum_status)
        for f in scan_path(tmp_path)
        if f.role in {"kem", "kex"}
    }
    assert groups == {
        ("X25519MLKEM768", 7, QuantumStatus.HYBRID),
        ("X25519", 8, QuantumStatus.VULNERABLE),
    }


def test_go_curve_preferences_require_crypto_tls_config(tmp_path):
    (tmp_path / "server.go").write_text(
        'package main\n'
        'import "crypto/tls"\n'
        'var options = custom{CurvePreferences: []tls.CurveID{tls.X25519}}\n'
        'var text = `tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}`\n'
        'var config = tls.Config{}\n'
    )
    assert not any(f.family == "X25519" for f in scan_path(tmp_path))


def test_openssl_groups_are_named_with_the_original_source_line(tmp_path):
    (tmp_path / "openssl.cnf").write_text(
        '[tls_config]\n'
        'Groups = "secp384r1mlkem1024:X25519MLKEM768:secp384r1"\n'
        '# Groups = SecP256r1MLKEM768\n'
    )
    findings = deduplicate(list(scan_path(tmp_path)))
    assert any(
        (f.family, f.parameter_set, f.evidence_line, f.quantum_status)
        == ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024", 2, QuantumStatus.HYBRID)
        for f in findings
    )
    assert any(f.family == "ECC-P-384" for f in findings)
    assert not any(f.family == "SecP256r1MLKEM768" for f in findings)


def test_ssh_cbom_preserves_sizes_and_ignores_removed_algorithms(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "sshd_config").write_text(
        'Ciphers +aes128-cbc,aes256-cbc,chacha20-poly1305@openssh.com\n'
        'Ciphers -aes192-cbc\n'
    )
    (source / "other.conf").write_text("Ciphers aes192-cbc\n")
    out = tmp_path / "out"

    result = CliRunner().invoke(cli, ["scan", str(source), "--out", str(out)])

    assert result.exit_code == 0, result.output
    components = json.loads((out / "cbom.json").read_text())["components"]
    aes = [component for component in components if component["name"] == "AES"]
    parameters = [component["cryptoProperties"]["algorithmProperties"] for component in aes]
    assert {(p["parameterSetIdentifier"], p["mode"]) for p in parameters} == {("128", "cbc"), ("256", "cbc")}
    assert any(component["name"] == "ChaCha20-Poly1305" for component in components)


def test_named_hybrid_does_not_imply_a_separate_classical_group(tmp_path):
    (tmp_path / "openssl.cnf").write_text("Groups = SecP256r1MLKEM768:SecP384r1MLKEM1024\n")
    families = {f.family for f in scan_path(tmp_path)}
    assert {"SecP256r1MLKEM768", "SecP384r1MLKEM1024"} <= families
    assert not ({"ECC-P-256", "ECC-P-384", "ECDSA"} & families)


def test_underscore_delimited_curve_spec_stays_recognized(tmp_path):
    spec = "_".join(("ECC", "NIST", f"P{256}"))
    (tmp_path / "kms.tf").write_text(f'customer_master_key_spec = "{spec}"\n')
    assert any(f.family == "ECDSA" and f.parameter_set == "P-256" for f in scan_path(tmp_path))
