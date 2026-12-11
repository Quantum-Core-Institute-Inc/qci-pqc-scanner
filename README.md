# QCI Crypto Inventory Platform

**A cryptographic inventory of source, config, and artifacts. Exports a CycloneDX 1.6 CBOM. Not a complete bill of materials.**

[![CI](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![CycloneDX 1.6](https://img.shields.io/badge/CycloneDX-1.6-green.svg)](https://cyclonedx.org/)

**Version:** 3.1.4

**3.1.4** names what replaces a classical algorithm, reports coverage as a number, estimates effort from the change type, names the quantum level, proves a finding is gone, names the NIST security level, and flags data that outlives its deadline. Release notes: [v3.1.4](docs/releases/v3.1.4.md).

**3.1.3** flags certificates expiring within 90 days, labels a finding as config, source, or artifact, maps a family to its NIST control, and names what the scan did not read. Release notes: [v3.1.3](docs/releases/v3.1.3.md).

**3.1.2** adds a one-page summary, a diff against the last scan, and locks that an expired exception fails the build. Release notes: [v3.1.2](docs/releases/v3.1.2.md).

**3.1.1** reports unknown for a library with no version, unassigned for a finding with no owner, and a 2030 deadline for RSA and elliptic curve. Release notes: [v3.1.1](docs/releases/v3.1.1.md).

**3.1.0** imports a CycloneDX CBOM, reconciles it with the scan, links a finding to its dependency, and writes a migration record. Release notes: [v3.1.0](docs/releases/v3.1.0.md).

**3.0.0** adds scan visibility, shared Python wrapper attribution, application-scoped SBOM evidence, and expanded AWS TLS policy mappings. See the [3.0.0 release notes](docs/releases/v3.0.0.md) and the [changelog](CHANGELOG.md).

**Author:** Quantum Core Institute  
**License:** MIT (see [LICENSE](LICENSE))

---

## What it does

`qci-pqc` scans source code and configuration for cryptographic usage, classifies findings by quantum risk, and produces:

- A **readiness score** with a transparent formula
- A **CycloneDX 1.6 CBOM** (schema-validated)
- **SARIF 2.1.0** for CI integration
- A self-contained **HTML report** with prioritization, timelines, and recommendations. Findings are ordered by data lifetime, key exchange above signatures.
- A **MIGRATION.md** that splits classical, hybrid, and post-quantum, and names key establishment and signatures apart
- **Evidence artifacts** (manifest with ruleset hash, optional ticket export)
- **CBOM import and reconciliation.** Read a CycloneDX CBOM another tool produced and compare it with the scan: both, only in the scan, only in the import
- **Dependency linking.** A finding names the library whose manifest is nearest. A library with no version says unknown
- A **one-page summary.** Vulnerable count, the nearest deadline, and what is unassigned
- A **diff against the last scan.** New, resolved, and unchanged
- A **2030 deadline** on RSA and elliptic curve, per NIST IR 8547. A finding with no owner says unassigned
- An **expiry alert.** A certificate expiring within 90 days is flagged
- A **change type.** A finding is labeled config, source, or artifact
- A **NIST control.** A family maps to IR 8547 or SP 800-131A
- **Scan gaps.** What the scan did not read, with the reason
- A **migration path.** RSA says ML-KEM-768 or ML-DSA-65
- **Coverage** as a number. Scanned over scanned plus skipped
- An **effort estimate.** Config is a day. Source is a project
- A **quantum level.** Classical is none. Post-quantum is named
- A **remediation proof.** Present in the baseline and absent now
- A **NIST security level.** ML-KEM is 3. LMS is 5
- **Harvest-now-decrypt-later.** Data that outlives the deadline

It is designed to support NIST IR 8547 transition planning and FIPS 203/204/205 adoption.

> **Important:** This is a pattern-based inventory tool, not a complete assurance product.  
> See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for scope and accuracy bounds.

---

## Quick start

With Python 3.10 or later, download the wheel and `SHA256SUMS` from the [latest GitHub release](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/releases/latest). [Verify the wheel checksum](docs/OPERATOR.md#1-download-and-verify-the-wheel), then run the following in the folder where you saved it. The example uses the v3.1.0 wheel.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install "./qci_pqc_scan-3.1.0-py3-none-any.whl[x509]"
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

### On the QCI CBOM Benchmark

QCI scanner [v3.1.0](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/releases/tag/v3.1.0) was measured using the internal adapter on [CBOM Benchmark 2.6.10](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark/tree/v2.6.10). These results are from a local replay of the public corpus.

| Metric | Value |
| --- | --- |
| Recall | 90.5% (371 of 410) |
| Precision | 100.0% (0 false positives) |
| Parameters correct (of detected) | 93.8% |
| Configuration recall | 98.4% (61 of 62) |
| Completeness of detected configurations | 100% (61 of 61) |
| PQC findings | 44 of 44 |
| Binary honesty | Pass |

Benchmark 2.6.10 includes the [fixture-scoring correction](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark/pull/84). Replaying the same v3.0.0 CBOM with the earlier 2.6.9 scorer at `5e540ac` yielded 98.1% precision because it counted seven findings from separately scored fixtures.

### Bundled calibration

The bundled `tests/corpus` suite is a development check. See the [calibration report](docs/CALIBRATION.md) for the v3.1.0 run, its scoring rules, and historical results. See [scanner limitations](docs/LIMITATIONS.md) for coverage boundaries.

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
