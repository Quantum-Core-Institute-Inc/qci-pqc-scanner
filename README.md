# QCI Crypto Inventory Platform

**A cryptographic inventory of source, config, and artifacts. Exports a CycloneDX 1.6 CBOM. Not a complete bill of materials.**

[![CI](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![CycloneDX 1.6](https://img.shields.io/badge/CycloneDX-1.6-green.svg)](https://cyclonedx.org/)

**Version:** 3.0.0

**3.0.0** reports which evidence layers a scan inspected, which settings remain unresolved, and which runtime layers are unavailable. It also adds shared Python wrapper attribution, optional application-scoped SBOM evidence, and more verified AWS TLS policy mappings. See the [3.0.0 release notes](RELEASE-3.0.0.md).

**2.8.0** inventories TLS policy evidence in checked-in Terraform AWS load-balancer listeners, Kubernetes Ingress and Gateway API objects, and Envoy static listeners. See the [2.8.0 release notes](RELEASE-2.8.0.md).

**2.7.0** adds per-application ownership and data lifetime, with evidence and remediation ticket readiness in the scan reports. See the [2.7.0 release notes](RELEASE-2.7.0.md).

**2.6.0** adds application and library links in the CycloneDX CBOM, version evidence for supported Python dependencies, and OpenSSL package-build evidence for flattened Debian-family image archives. See the [2.6.0 release notes](RELEASE-2.6.0.md).

**2.5.0** improves detection in source, configuration, and certificates. On Benchmark 2.6.8, it detects 371 of 410 findings with zero false positives and detects all 44 PQC findings. See the [2.5.0 release notes](RELEASE-2.5.0.md).

**2.4.0** adds a second corpus. A certificate links to its key and its signature. Twenty files, labeled by hand, not the testbench. 17 of 17, zero false positives. Release notes: [RELEASE-2.4.0.md](RELEASE-2.4.0.md).

**2.3.6** is the first release above 99% precision. 99.7% on Benchmark 2.6.8, one false positive that does not reproduce.

**2.3.5** detects SHA-384 and SHA3-256 fully, reads DER certificates, and emits both halves of a signature algorithm when the public key is post-quantum.

**2.3.4.7** reads dependency versions from lockfiles, detects LMS and XMSS, and states when key exchange and signatures differ. A waiver key matches. Release notes: [RELEASE-2.3.4.7.md](RELEASE-2.3.4.7.md).

**2.3.4.5** reads compiled and minified code instead of skipping it: minified JavaScript, Java class files and archives, and native ELF binaries. It also carries the TLS cipher-suite work of 2.3.4.4, which was never tagged. Release notes: [RELEASE-2.3.4.5.md](RELEASE-2.3.4.5.md).

**2.3.4.2** scans binaries for algorithm strings, reads parameters from the statement, from a name the file defines once, and from a later call on the object, and opens the config file types that were skipped. Release notes: [RELEASE-2.3.4.2.md](RELEASE-2.3.4.2.md).

**Author:** Quantum Core Institute  
**License:** MIT (see [LICENSE](LICENSE))

---

## What it does

`qci-pqc` scans source code and configuration for cryptographic usage, classifies findings by quantum risk, and produces:

- A **readiness score** with a transparent formula
- A **CycloneDX 1.6 CBOM** (schema-validated)
- **SARIF 2.1.0** for CI integration
- A self-contained **HTML report** with prioritization, timelines, and recommendations
- **Evidence artifacts** (manifest with ruleset hash, optional ticket export)

It is designed to support NIST IR 8547 transition planning and FIPS 203/204/205 adoption.

> **Important:** This is a pattern-based inventory tool, not a complete assurance product.  
> See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for scope and accuracy bounds.

---

## Quick start

With Python 3.10 or later, download the wheel and `SHA256SUMS` from the [latest GitHub release](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/releases/latest). [Verify the wheel checksum](docs/OPERATOR.md#1-download-and-verify-the-wheel), then run the following in the folder where you saved it. The example uses the v3.0.0 wheel.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install "./qci_pqc_scan-3.0.0-py3-none-any.whl[x509]"
qci-pqc --version
qci-pqc scan "/path/to/your/project" --out "./qci-scan-results"
```

Open `qci-scan-results/report.html` in your browser. See the [Operator & Auditor Guide](docs/OPERATOR.md#install-and-run-a-scan) for Windows PowerShell commands, certificate support, and how to read skipped-input notices.

### Docker

```bash
docker build -t qci-pqc-scan .
docker run --rm -v $(pwd):/work qci-pqc-scan scan /work --out /work/reports
```

---

## Features

| Capability | Description |
|------------|-------------|
| **Multi-adapter scanning** | Internal patterns, Semgrep, cryptoscan, qscan |
| **PQC detection** | ML-KEM, ML-DSA, SLH-DSA, FN-DSA, hybrids, pre-standard names |
| **Classical risk** | RSA, ECDSA, Ed25519, DH/ECDH, MD5, SHA-1, weak TLS/SSH |
| **Certificate & config inventory** | PEM keys/certs, nginx/Apache TLS, `sshd_config` |
| **Deduplication** | Merges overlapping findings across adapters |
| **Prioritization** | Heuristics for root CA, external-facing, long-lived data |
| **NIST alignment** | IR 8547 timelines, FIPS parameter recommendations, phase tagging |
| **Calibration** | Measured precision/recall on the golden corpus |
| **Reproducible evidence** | `--reproducible` mode with stable IDs and ruleset hash |
| **Compliance workflow** | Baselines, ignore lists, ticket export, evidence manifest |

---

## Usage

### Basic scan

```bash
qci-pqc scan /path/to/code --out reports
```

### Local web UI

```bash
qci-pqc serve
# open http://127.0.0.1:8080
```

Same engine as the CLI. Enter a path, run a scan, view the report in the browser.

### Common options

```bash
# Multiple adapters + deduplication
qci-pqc scan /path --adapter "internal,semgrep" --out reports

# Fail CI if Shor-vulnerable findings exist
qci-pqc scan /path --fail-on vulnerable

# Machine-readable summary
qci-pqc scan /path --json

# Verbose finding list
qci-pqc scan /path --verbose

# Calibration metrics only (no report)
qci-pqc scan tests/corpus --calibrate
qci-pqc scan tests/corpus --calibrate --json

# Reproducible / audit mode
qci-pqc scan /path --reproducible --out reports
```

### Compliance workflow

```bash
# Establish baseline
qci-pqc scan /path --save-baseline baseline.json --out reports

# Later: show new vs resolved
qci-pqc scan /path --baseline baseline.json --out reports

# Ignore accepted findings
qci-pqc scan /path --ignore ignore.txt

# Attach owner / system metadata
qci-pqc scan /path --metadata meta.json

# Export tickets for GRC tools
qci-pqc scan /path --tickets
```

`ignore.txt` format (one per line):
```
RSA|sample.py|6
MD5|CryptoExample.java
```

`meta.json` example:
```json
{
  "owner": "security-team",
  "system": "payments-api",
  "data_lifetime": "10-years"
}
```

---

## pql-cli

The v0.9 operator CLI. `qci-pqc` remains the full scanner.

```bash
pql-cli scan . --out reports --save-baseline baseline.json
pql-cli diff . --baseline baseline.json
pql-cli gate . --policy policy.json --accepted-risks accepted.json
pql-cli org repo-a/cbom.json repo-b/cbom.json --out org-cbom.json
pql-cli trend --score 70 --ticket-ready 61
```

`diff` exits 1 on a new finding. `gate` exits 1 if the policy fails. An accepted risk needs an owner, a reason, and an expiry.

## CLI reference

| Flag | Description |
|------|-------------|
| `--out`, `-o` | Output directory (default: `qci-pqc-out`) |
| `--adapter`, `-a` | `internal`, `semgrep`, `cryptoscan`, `qscan`, or comma-separated list |
| `--fail-on` | `vulnerable`, `weak`, or `none` (exit code 1) |
| `--no-dedupe` | Disable deduplication |
| `--ignore` | Ignore file |
| `--baseline` / `--save-baseline` | Diff against / write baseline |
| `--tickets` | Export ready remediation tickets to `tickets.json` |
| `--metadata` | JSON with owner, system, data_lifetime |
| `--calibrate` | Print precision/recall and exit |
| `--verbose`, `-v` | Print each finding |
| `--json` | JSON summary on stdout |
| `--reproducible` | Stable IDs, no timestamps, content-addressed CBOM serial |

---

## Outputs

| File | Purpose |
|------|---------|
| `report.html` | Human-readable readiness report. This is the file a reviewer should open. |
| `cbom.json` | CycloneDX 1.6 CBOM (schema-validated) |
| `graph.json` | Dependency graph with application path, boundary manifest, library, finding, and evidence path |
| `results.sarif` | SARIF 2.1.0 for CI / code scanning |
| `findings.json` | Structured findings |
| `evidence-manifest.json` | SHA-256 hashes, ruleset hash, scanner version |
| `tickets.json` | Optional GRC/ticket export (`--tickets`) |

### Readiness score

```
score = clamp(0, 100, 100 - (vulnerable × 15) - (weak × 5) + (pqc × 2))
```

Shown with full breakdown in the HTML report.

---

## Architecture

```
src/qci_pqc/
├── cli.py           # Click CLI
├── adapters.py      # Pluggable scanners
├── scanner.py       # Internal pattern engine
├── rules/crypto.yml # Semgrep rules
├── dedupe.py        # Cross-adapter deduplication
├── enrich.py        # Prioritization, timelines, recommendations
├── scoring.py       # Readiness score + coverage
├── calibrate.py     # Precision/recall against golden corpus
├── certs.py         # PEM / certificate inspection
├── compliance.py    # Baseline, ignore, evidence, tickets
├── report.py        # HTML, CBOM, SARIF
└── models.py        # Finding, Inventory
```

**Adapters**
- `internal` — Built-in regex scanner (always available)
- `semgrep` — AST-based rules (`src/qci_pqc/rules/crypto.yml`)
- `cryptoscan` — Wrapper for [csnp/cryptoscan](https://github.com/csnp/cryptoscan)
- `qscan` — Wrapper for [@quantakrypto/qscan](https://github.com/quantakrypto/pqc-tools)

---

## Accuracy

Measured on the golden corpus (`tests/corpus`) — see [docs/CALIBRATION.md](docs/CALIBRATION.md):

| Metric | Value |
|--------|-------|
| Recall | **1.0** |
| Precision | **0.744** |
| True positives | 32 / 32 |
| False positives (negative files) | **0** |

```bash
qci-pqc scan tests/corpus --calibrate
PYTHONPATH=src python -m pytest tests/test_calibration.py -q
```

These numbers apply to the included corpus only. They are not a claim of complete coverage.

### On the QCI CBOM Benchmark

The [main commit through PR #316](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/commit/1dc44cac50eee3cef25dff2829af4a8bf37151fb) was measured on [QCI CBOM Benchmark 2.6.8](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark/tree/v2.6.8), before the v2.5.0 version bump.

| Metric | Value |
|--------|-------|
| Recall | 90.5% (371 of 410) |
| Precision | 100% (0 false positives) |
| Parameters correct (of detected) | 93.8% |
| Configuration recall | 98.4% |
| Completeness of detected configurations | 100% |
| PQC findings | 44 of 44 |
| Binary honesty | Pass |

See the [v2.5.0 release notes](RELEASE-2.5.0.md) for changes and [calibration results](docs/CALIBRATION.md) for benchmark history.

#### Historical run on Benchmark 2.6.6

Version 2.3.4.5, measured on [QCI CBOM Benchmark](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark) 2.6.6 (410 findings across seven languages, certificates, keys, configs and compiled code):

| Metric | Value |
|--------|-------|
| Recall | 76.6% (79.8% in the scanner's declared scope) |
| Precision | 100%, no false positives |
| PQC over-claims | 0 |
| Parameters correct (of detected) | 92.7% |
| Ticket-ready (of detected) | 86.9% |
| Crypto libraries in the right manifest | 27 of 28 |
| Overfit gap on a private holdout set | -1.6 points (95% interval -6.5 to +3.2), not significant |

Quantum Core Institute writes both this scanner and the benchmark, so check the result instead of taking it on trust. The benchmark publishes the evidence bundle for this run (`evidence/qci-v2.3.4.5`), which `bench.py verify` re-derives from the scanner's raw output, and [its comparison](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark/blob/main/reports/comparison.md) scores other scanners on the same corpus.

Version 2.3.4.3 scored 62.2% recall on the same corpus. The gain is TLS cipher suites, minified JavaScript, compiled Java and native binaries.

Where 2.3.4.5 falls short on that corpus: non-code assets (39 of 66 findings, with IPsec configs the largest in-scope gap), string assembly, reflection and hand-rolled algorithms (12 of 42 Tier 5 findings missed), and SHA3-256, LMS and XMSS, which it does not detect. The benchmark's [findings for this scanner](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark/blob/main/integrations/qci-pqc/FINDINGS.md) list each gap.

What the scanner does not cover is in [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

---

## Algorithms detected

At risk. These are what the inventory exists to find.

| Algorithm | Status | Why |
|-----------|--------|-----|
| RSA, DSA, DH | Vulnerable | Shor's algorithm breaks them |
| ECDSA, ECDH, Ed25519 | Vulnerable | Shor's algorithm breaks them |
| MD5, SHA-1, DES | Weak | Broken classically |
| AES, SHA-256, SHA-512 | Safe symmetric | Not broken by Shor. Key size still matters. |

The replacements.

| Algorithm | Standard | Role | Former name |
|-----------|----------|------|-------------|
| ML-KEM (512/768/1024) | FIPS 203 | Key encapsulation | Kyber |
| ML-DSA (44/65/87) | FIPS 204 | Signatures | Dilithium |
| SLH-DSA | FIPS 205 | Hash-based signatures | SPHINCS+ |
| FN-DSA | FIPS 206 (draft) | Compact signatures | Falcon |
| Hybrids (e.g. X25519+ML-KEM) | — | Transition | — |

Also TLS and SSH configuration signals.

---

## Documentation

- [The precision rule](docs/PRECISION-RULE.md). A pattern is not merged unless the negative control passes.

- [How a finding is made](docs/HOW-A-FINDING.md). What is read, how a name becomes a finding, what is written.

| Document | Contents |
|----------|----------|
| [docs/OPERATOR.md](docs/OPERATOR.md) | Installation, first scan, output interpretation, and audit evidence |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | Scope, out-of-scope items, accuracy bounds |
| [docs/NIST-PQC-Migration-Guide.md](docs/NIST-PQC-Migration-Guide.md) | Phased migration aligned with IR 8547 |
| [docs/ML-DSA.md](docs/ML-DSA.md) | ML-DSA (FIPS 204) reference |

---

## Development

CI must pass before merge to `main`. See [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md).

For an editable checkout, clone the repository and install the development and certificate extras:

```bash
git clone https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner.git
cd qci-pqc-scanner
python -m pip install -e ".[dev,x509]"

# Run tests
PYTHONPATH=src python -m pytest tests/ -q

# Calibration
qci-pqc scan tests/corpus --calibrate

# Schema-validated CBOM (requires network for schema fetch)
# See .github/workflows/ci.yml
```

CI (`.github/workflows/ci.yml`) runs:
- Golden corpus tests
- Calibration gate (recall ≥ 0.9, zero FP on negative files)
- CBOM schema validation against CycloneDX 1.6
- Reproducible smoke scan
- Version consistency check

---

## Attribution

Coverage scoring approach is inspired by [ShorList](https://github.com/shorlist/shorlist) (CC BY 4.0).  
This project is an independent implementation.

---


## Version history

| Version | Summary |
|---|---|
| 3.0.0 | Scan visibility, shared Python wrapper attribution, supplied SBOM evidence, and expanded AWS TLS policy mappings. |
| 2.8.0 | TLS policies in checked-in Terraform, Kubernetes, and Envoy infrastructure. |
| 2.7.0 | Application ownership and remediation ticket readiness. |
| 2.6.0 | Application and library graph with version evidence. |
| 2.5.0 | Expanded detection and ticket-ready X.509 evidence. |
| 2.4.0 | Independent corpus. Second release above 99%. |
| 2.3.6 | Precision 99.7%. Log lines are not uses. |
| 2.3.5 | Version bump. |
| 2.3.4.8 | SHA3 by size, TEA, LMS/XMSS keys. |
| 2.3.4.7 | Versions from lockfiles. LMS and XMSS. Role summary. |
| 2.3.4.5 | Minified JavaScript, compiled Java and native binaries read instead of skipped. |
| 2.3.4.4 | Not tagged. TLS cipher suites reported one by one. Protocol versions from more servers and languages. |
| 2.3.4.3 | File-wide parameter search removed. |
| 2.3.4.2 | Binary string scan. Parameters from the statement, a name, or a later call. Config file types. |
| 2.3.4.1 | Every pass checks the boundary. Wrapper match uses the nearest function. |
| 2.3.4 | Corrupt nested archive recorded. Source pass stays inside the tree. |
| 2.3.3 | Linked image blocked. Corrupt archive fails the gate. Manifest hashes only this run. |
| 2.3.2 | Out-of-tree artifact blocked. Partial scan fails the gate. Manifest hashes the final files. |
| 2.3.1 | Policy gate, finding identity, score, classification, boundaries, coverage, evidence, supplier CBOM. |
| 2.3.0 | Artifact scanner: class, method, JAR, WAR, wheel, image, ELF, PE. Separate score. |
| 2.2.1 | v1.16.1 review: literals removed, path dedupe, parameters from the call, one string rule. |
| 2.2.0 | C# and Rust. Terraform and CloudFormation. Dependency graph in the report. |
| 2.1.0 | Artifact corpus, separate scores, provenance on every path, 1.x baselines still load. |
| 2.0.0 | Artifact scan, cross-module constants, separate scores, CBOM provenance. |
| 1.1.0 | Customer corpus, same-line parameters, adapter credit, stable exception keys. Precision 100%, over-claims 0. |
| 1.0.0 | First gate release. pql-cli, policy, regression gate, scheduled scans. Recall 72.9%, precision 100% on v12. |
| 0.9.0 | pql-cli. Scheduled scans, org inventory, exceptions with expiry, regression gate, stable IDs, score trend. |
| 0.8.0 | Calibration published, signed releases, baseline diff, policy gate, dependencies in the CBOM, operator guide. |
| 0.7.0 | Complete. Precision 100%, parameters 71.2%, ticket-ready 61.4% on v12. Gates locked. TLS and hybrid names credited. nginx, OpenSSL, and JWKS asset lines. |
| 0.6.0 | Precision 100%, zero false positives, parameter fields, JSON/JWKS resolver |
| 0.5.0 | Named hybrid groups, certificate and protocol CBOM fields, constant propagation |
| 0.4.0 | X.509 and PKCS#8 parsing, SSH detection, calibration gate, reproducible evidence |
| 0.3.0 | Policy-as-code, accepted-risk tracking, release workflow |

## License

MIT — see [LICENSE](LICENSE).

---

## Support

For issues and feature requests, use the GitHub issue tracker.  
Quantum Core Institute — PQC readiness tooling.
