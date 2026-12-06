import json
from datetime import datetime, timedelta, timezone

import pytest
from click.testing import CliRunner

from qci_pqc import certs
from qci_pqc.cli import cli
from qci_pqc.coverage import summary
from qci_pqc.scanner import scan_path


@pytest.fixture(scope="module")
def der_certificate():
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key

    key = generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "DER fixture")])
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA512())
        .public_bytes(serialization.Encoding.DER)
    )


@pytest.mark.parametrize("suffix", [".der", ".cer", ".crt"])
def test_binary_certificate_is_parsed_and_counted_as_covered(tmp_path, der_certificate, suffix):
    (tmp_path / f"server{suffix}").write_bytes(der_certificate)
    findings = list(scan_path(tmp_path))

    assert {(f.family, f.role, f.parameter_set) for f in findings} == {
        ("RSA", "cert", "RSA-2048"),
        ("SHA-512", "sign", "SHA-512"),
    }
    assert "x509" in summary()["parsers"]
    assert not summary()["partial"]


def test_der_certificate_reports_partial_coverage_without_optional_dependency(tmp_path, monkeypatch):
    (tmp_path / "server.der").write_bytes(b"\x30\x82\x00\x10")
    monkeypatch.setattr(certs, "HAS_CRYPTO", False)

    assert list(scan_path(tmp_path)) == []
    assert summary()["skipped"] == ["server.der: cryptography not installed; DER certificate not parsed"]


def test_invalid_der_certificate_is_reported_as_incomplete(tmp_path):
    pytest.importorskip("cryptography.x509")
    target = tmp_path / "target"
    target.mkdir()
    (target / "invalid.der").write_bytes(b"\x30\x82\x00\x10not-a-real-cert")
    output = tmp_path / "reports"

    result = CliRunner().invoke(cli, ["scan", str(target), "--out", str(output)])

    assert result.exit_code == 1
    coverage = json.loads((output / "scan-coverage.json").read_text())
    assert coverage["skipped"] == ["invalid.der: invalid or unsupported DER certificate"]
