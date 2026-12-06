from datetime import datetime, timezone

import pytest

from qci_pqc.certs import _from_cert
from qci_pqc.models import QuantumStatus


@pytest.mark.parametrize(
    ("public_key_oid", "signature_oid", "key_family", "signature_family", "signature_status"),
    [
        (17, 18, "ML-DSA-44", "ML-DSA-65", QuantumStatus.PQC),
        (18, 19, "ML-DSA-65", "ML-DSA-87", QuantumStatus.PQC),
        (19, 17, "ML-DSA-87", "ML-DSA-44", QuantumStatus.PQC),
        (19, 99, "ML-DSA-87", "2.16.840.1.101.3.4.3.99", QuantumStatus.UNKNOWN),
    ],
)
def test_certificate_oids_survive_unavailable_backend_algorithms(
    public_key_oid, signature_oid, key_family, signature_family, signature_status
):
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.exceptions import UnsupportedAlgorithm

    class Certificate:
        public_key_algorithm_oid = x509.ObjectIdentifier(f"2.16.840.1.101.3.4.3.{public_key_oid}")
        signature_algorithm_oid = x509.ObjectIdentifier(f"2.16.840.1.101.3.4.3.{signature_oid}")
        not_valid_before_utc = datetime(2026, 1, 1, tzinfo=timezone.utc)
        not_valid_after_utc = datetime(2030, 1, 1, tzinfo=timezone.utc)
        subject = issuer = x509.Name([])

        def fingerprint(self, algorithm):
            return b"fixture"

        def public_key(self):
            raise UnsupportedAlgorithm("Test backend cannot load the public key")

        @property
        def signature_hash_algorithm(self):
            raise UnsupportedAlgorithm("Test backend does not expose this signature hash")

    findings = _from_cert(Certificate(), "signer.pem")

    assert [(f.role, f.family, f.parameter_set, f.quantum_status) for f in findings] == [
        ("cert", key_family, key_family, QuantumStatus.PQC),
        ("sign", signature_family, signature_family, signature_status),
    ]
