# Locks

A closed family stays closed. CI fails if one drops.

| Lock | What it protects |
|------|------------------|
| SHA-384 | The certificate signature normalization. |
| SHA3-256 | Reported by size, not as a generic family. |
| LMS, XMSS | Stateful signatures, including by SPKI OID. |
| TEA | The delta constant, with the word. |
| RSA on a PQC certificate | PQ-AS-04. The signature key is emitted only when the public key is post-quantum. |

Recall may move. These may not.

The tests are in `tests/test_locks.py`. The workflow is `.github/workflows/locks.yml`.
