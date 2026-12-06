# QCI Crypto Inventory 2.3.5

## What changed
- SHA-384 and SHA3-256 are fully detected.
- A DER certificate is read, not skipped.
- A signature that names a hash and a key emits both, and only when the public key is post-quantum. That restores the RSA on an ML-DSA certificate without reporting the key twice on a classical one.

## Open
Precision is 96.6% on Benchmark 2.6.7. Ten false positives are still unnamed.
