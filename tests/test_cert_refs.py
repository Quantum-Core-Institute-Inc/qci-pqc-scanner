import json
from datetime import datetime, timezone

import pytest

from qci_pqc.certs import inspect_pem
from qci_pqc.dedupe import deduplicate
from qci_pqc.models import Inventory
from qci_pqc.reconcile import reconcile
from qci_pqc.report import to_cyclonedx


def test_certificate_bundle_exports_distinct_keys_and_signatures(tmp_path):
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key

    ca_key = generate_private_key(public_exponent=65537, key_size=2048)
    leaf_key = generate_private_key(public_exponent=65537, key_size=2048)
    starts = datetime(2026, 1, 1, 7, 8, 9, tzinfo=timezone.utc)
    expires = datetime(2030, 1, 2, 12, 34, 56, tzinfo=timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "ca")])
    leaf_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "leaf")])
    unmarked_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "unmarked")])

    def builder(name, key):
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(starts)
            .not_valid_after(expires)
        )

    ca = builder(ca_name, ca_key).sign(ca_key, hashes.SHA512())
    usage = x509.KeyUsage(False, False, True, False, False, False, False, False, False)
    leaf = builder(leaf_name, leaf_key).add_extension(usage, True).sign(ca_key, hashes.SHA256())
    unmarked = builder(unmarked_name, leaf_key).sign(ca_key, hashes.SHA256())
    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(
        b"".join(cert.public_bytes(serialization.Encoding.PEM) for cert in (ca, leaf, unmarked, ca))
    )

    findings = deduplicate(inspect_pem(bundle, tmp_path))
    assert len(findings) == 6
    for index, finding in enumerate(findings):
        finding.id = f"test-{index}"
    cbom = to_cyclonedx(Inventory("cert-test", findings=findings))
    certificates = cbom["components"]
    assert len(certificates) == 3
    expected = {"CN=ca": (ca, "signature"), "CN=leaf": (leaf, "pke"), "CN=unmarked": (unmarked, "unknown")}
    all_refs = set()
    for certificate in certificates:
        components = {child["bom-ref"]: child for child in certificate["components"]}
        refs = set(components) | {certificate["bom-ref"]}
        assert len(refs) == 4 and all_refs.isdisjoint(refs)
        all_refs.update(refs)
        props = certificate["cryptoProperties"]["certificateProperties"]
        original, primitive = expected.pop(props["subjectName"])
        assert props["issuerName"] == "CN=ca"
        assert props["notValidBefore"] == starts.isoformat()
        assert props["notValidAfter"] == expires.isoformat()

        key = components[props["subjectPublicKeyRef"]]["cryptoProperties"]["relatedCryptoMaterialProperties"]
        assert key["type"] == "public-key"
        assert key["size"] == 2048
        algorithm = components[key["algorithmRef"]]["cryptoProperties"]
        assert algorithm["algorithmProperties"]["primitive"] == primitive
        signature = components[props["signatureAlgorithmRef"]]["cryptoProperties"]
        assert signature["oid"] == original.signature_algorithm_oid.dotted_string
        assert signature["algorithmProperties"]["primitive"] == "signature"
    assert not expected
    supplier = tmp_path / "supplier.json"
    supplier.write_text(json.dumps(cbom))
    assert reconcile(findings, supplier)["only_in_scan"] == []

    subjects = [finding for finding in findings if finding.certificate_role == "subject-key"]
    cbom = to_cyclonedx(Inventory("cert-test", findings=subjects))
    for certificate in cbom["components"]:
        props = certificate["cryptoProperties"]["certificateProperties"]
        assert "signatureAlgorithmRef" not in props
        assert props["subjectPublicKeyRef"] in {child["bom-ref"] for child in certificate["components"]}
