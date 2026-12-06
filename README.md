# QCI Crypto Inventory Platform

**A cryptographic inventory of source, config, and artifacts. Exports a CycloneDX 1.6 CBOM. Not a complete bill of materials.**

[![CI](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![CycloneDX 1.6](https://img.shields.io/badge/CycloneDX-1.6-green.svg)](https://cyclonedx.org/)

**Version:** 3.0.0

**3.0.0** adds scan visibility, shared Python wrapper attribution, application-scoped SBOM evidence, and expanded AWS TLS policy mappings. See the [3.0.0 release notes](docs/releases/v3.0.0.md) and the [changelog](CHANGELOG.md).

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

See the [v2.5.0 release notes](docs/releases/v2.5.0.md) for changes and [calibration results](docs/CALIBRATION.md) for benchmark history.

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

See the [changelog](CHANGELOG.md) for changes by version and links to the detailed release notes.

MIT — see [LICENSE](LICENSE).

---

## Support

For issues and feature requests, use the GitHub issue tracker.  
Quantum Core Institute — PQC readiness tooling.
