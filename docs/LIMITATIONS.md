# Limitations

QCI scans supplied files. The [scan visibility report](OPERATOR.md#scan-visibility) records inspected, partially inspected, skipped, and unavailable evidence for each scan, with source locations for infrastructure findings and reasons for unresolved settings.

## In scope
- Source and configuration, as in 1.x
- Compiled artifacts: JCA calls in `.class` bytecode (algorithm, key size, curve, mode), JARs, WARs, wheels, image tarballs, ELF `DT_NEEDED`, PE imports, native libraries by name
- Minified JavaScript bundles, including those under `dist/`, `build/` and `target/`
- ELF binaries: functions imported from a crypto library (OpenSSL, libsodium), algorithm names handed to OpenSSL's fetch-by-name APIs, and crypto functions linked into a Go binary. Key size, curve and HMAC hash are read from the call site on x86-64 only
- A constant defined in another file of the same tree
- Checked-in Terraform AWS listener policies, selected Kubernetes and Envoy TLS settings, and verified AWS policy version floors
- One statically resolvable Python import hop to a supported PyCA AES-GCM wrapper
- Optional application-scoped CycloneDX JSON evidence for directly referenced PyCA dependencies

## Out of scope
- Obfuscated or packed code
- A name assembled at runtime: joined fragments, base64, or character codes. Tier 5.
- Deployed configuration, live endpoint negotiation, live KMS/HSM state, and live identity policy
- Runtime import paths, dynamic provider selection, Terraform provider defaults, and policies outside the verified mapping
- Native binaries that link their crypto statically with symbols stripped, or reach it through another library (a program that uses libcurl, not libcrypto, imports nothing from OpenSSL)
- Mach-O and PE binaries beyond their import tables; call-site parameters on architectures other than x86-64
- In a Go binary that links `crypto/tls`: the algorithms TLS itself brings in. They show the program speaks TLS, not what it chose
- One recall number that blends source and artifact

## Scores
Source and artifact are separate. A source recall does not describe artifact coverage, and the reverse is not true.

## Provenance
Each finding says source, config, or artifact. If it does not, the scan is not a current scan.
