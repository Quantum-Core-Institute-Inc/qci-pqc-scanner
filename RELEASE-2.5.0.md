# QCI Crypto Inventory 2.5.0

## Changes since 2.4.0

- Expanded detection of direct crypto APIs, strongSwan proposals, configured algorithms, and Node.js and TypeScript AES selections.
- Improved DSA and Go DES detection precision.
- Expanded X.509 detection, including ML-DSA certificates. CycloneDX exports preserve the subject, issuer, and exact validity dates and include references to the subject public key and signature algorithm.
- Improved configuration completeness and included built-in scanner rules in the wheel.

## Benchmark 2.6.8

The benchmark run on main through PR #316 detected **371 of 410** findings (90.5%) with **zero false positives**, up from 344 of 410 in v2.4.0. It detected **44 of 44 PQC findings**. Configuration recall reached **98.4%**, with **100% completeness** for detected configurations. Parameter accuracy was **93.8%** and binary honesty passed.

See [scanner limitations](docs/LIMITATIONS.md) for coverage boundaries.
