# QCI Crypto Inventory 2.3.6

The first release above 99% precision.

## What changed
- A log line is not a use. `warning`, `info`, `Printf` name an algorithm. They are not a finding, unless the line also calls a crypto API.
- `getattr(hashes, ...)` is a hash, not HMAC.
- Category names are not findings. `node:crypto` and a PQC library name are imports.
- TLS 1.3 is not reported as TLS 1.0. A certificate is not a private key. ML-DSA is not DSA.

## Measured
Benchmark 2.6.8, main before this tag: 83.9% recall, 99.7% precision, one false positive. SHA-384, SHA3-256, LMS, XMSS and TEA held. PQC 40 of 44.

## Open
One DSA finding in `metric_service.py` that does not reproduce on main. Gate 1 closes when the next release is also above 99%.
