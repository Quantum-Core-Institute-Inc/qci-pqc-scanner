import json

from click.testing import CliRunner

from qci_pqc.cli import cli
from qci_pqc.models import QuantumStatus
from qci_pqc.scanner import scan_path


def test_swanctl_proposals_report_exact_components(tmp_path):
    (tmp_path / "swanctl.conf").write_text(
        "connections {\n"
        "    proposals = aes256-sha256-modp2048, aes128gcm16-prfsha256-curve25519\n"
        "    esp_proposals = chacha20poly1305-x25519 # aes192\n"
        "}\n"
    )

    findings = list(scan_path(tmp_path))
    components = {
        (f.evidence_line, f.family, f.parameter_set)
        for f in findings
        if f.source_scanner == "qci-ipsec"
    }
    assert components == {
        (2, "AES", "256-CBC"),
        (2, "HMAC", "SHA-256"),
        (2, "DH", "2048"),
        (2, "AES", "128-GCM"),
        (2, "X25519", "X25519"),
        (3, "ChaCha20-Poly1305", "ChaCha20-Poly1305"),
        (3, "X25519", "X25519"),
    }
    assert any(f.family == "ChaCha20-Poly1305" for f in findings)


def test_legacy_ipsec_proposals_preserve_source_lines_and_weakness(tmp_path):
    (tmp_path / "ipsec.conf").write_text(
        'conn gateway\n    ike="3des-sha1-modp1024!"\n    esp=aes128-sha1!\n'
    )
    findings = list(scan_path(tmp_path))
    by_site = {(f.evidence_line, f.family): f for f in findings}
    group = by_site[2, "DH"]
    assert (group.parameter_set, group.quantum_status, group.classical_weak) == (
        "1024", QuantumStatus.VULNERABLE, True,
    )
    assert by_site[2, "HMAC"].parameter_set == "SHA-1"
    assert by_site[3, "AES"].parameter_set == "128-CBC"
    assert by_site[3, "HMAC"].parameter_set == "SHA-1"
    assert (2, "3DES") in by_site


def test_proposal_parser_requires_strongswan_context_and_exact_tokens(tmp_path):
    (tmp_path / "app.conf").write_text("proposals = aes256-sha256-modp2048\n")
    (tmp_path / "swanctl.conf").write_text(
        "# proposals = aes192-sha256\n"
        "comment = aes192-sha256\n"
        "proposals = default, notaes256-modp2048ish\n"
    )
    assert not any(f.source_scanner == "qci-ipsec" for f in scan_path(tmp_path))


def test_cli_cbom_preserves_distinct_proposal_modes(tmp_path):
    target = tmp_path / "src"
    target.mkdir()
    (target / "swanctl.conf").write_text("proposals = aes256-sha256, aes128gcm16\n")
    out = tmp_path / "out"

    result = CliRunner().invoke(cli, ["scan", str(target), "--out", str(out)])

    assert result.exit_code == 0, result.output
    components = json.loads((out / "cbom.json").read_text())["components"]
    aes_parameters = {
        (params["parameterSetIdentifier"], params["mode"])
        for component in components
        if component["name"] == "AES"
        for params in [component["cryptoProperties"]["algorithmProperties"]]
    }
    assert aes_parameters == {("256", "cbc"), ("128", "gcm")}
