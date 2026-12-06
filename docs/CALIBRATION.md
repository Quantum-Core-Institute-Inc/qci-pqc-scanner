# Published calibration results

## Bundled golden corpus

Measured on `tests/corpus` using the internal calibration command.

| Run | Expected positives | True positives | Recall | Calibration precision | FP (negative files) | Raw findings |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| v3.0.0, 2026-12-06 | 32 | 29 | 90.6% | 63.0% | 0 | 160 |
| Historical snapshot, 2026-11-10 | 32 | 32 | 100.0% | 74.4% | 0 | 97 |

The bundled calibrator uses a limited set of expected algorithm-family and filename pairs. Calibration precision is the share of recognized pairs that match an expected positive. The negative-file count tracks flagged findings in the negative or safe files separately. These metrics use the [bundled calibrator's scoring rules](../src/qci_pqc/calibrate.py).

## How to reproduce

```bash
qci-pqc scan tests/corpus --calibrate
qci-pqc scan tests/corpus --calibrate --json
```

## Corpus contents

- Positive: Python, Java, Go, JavaScript, PEM, PQC libraries, TLS config
- Negative: comments, documentation, safe-only files
- Real-world style: liboqs, CIRCL, BouncyCastle-style, OpenSSL-style names

## Scope

These numbers apply to this corpus only. They do not transfer automatically to arbitrary codebases. See [LIMITATIONS.md](LIMITATIONS.md).


## QCI CBOM Benchmark

### v3.0.0 on Benchmark 2.6.10

The [README results table](../README.md#on-the-qci-cbom-benchmark) reports a local replay using the v3.0.0 wheel built from the release source, the [Benchmark 2.6.10 tag](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark/tree/v2.6.10), and the `qci-pqc` adapter (1.3) with the NIST policy. The full public corpus was scored with all 410 expected findings. The scorer fingerprint was `9d3abf2017bf30ae` and the corpus fingerprint was `9ecce20d59d14efb`. This run covers the public corpus.

Rescoring the same CBOM with the earlier 2.6.9 scorer at [`5e540ac`](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark/commit/5e540acbd7d619dc2992c132effb4706887e3278) gives 98.1% precision (7 false positives). [The 2.6.10 scoring correction](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark/pull/84) keeps those fixtures in their dedicated sections. On both scorers, recall was 90.5% (371/410) and parameter accuracy was 93.8%.

### Pre-v2.5.0 baseline on Benchmark 2.6.8

The [main commit through PR #316](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/commit/1dc44cac50eee3cef25dff2829af4a8bf37151fb) recorded 90.5% recall (371/410), 100.0% precision (0 false positives), 93.8% parameter accuracy, 98.4% configuration recall, 100% completeness of detected configurations, and 44 of 44 PQC findings. Binary honesty passed. See the [v2.5.0 release notes](releases/v2.5.0.md).

### Historical run on Benchmark 2.6.6

Version 2.3.4.5, measured on [QCI CBOM Benchmark](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark) 2.6.6: 410 findings across seven languages, certificates, keys, configs and compiled code.

| Metric | In declared scope | Everything |
|--------|------:|------:|
| Recall | 79.8% | 76.6% |
| Precision | 100% | 100% |
| Parameters correct (of detected) | 92.6% | 92.7% |
| Ticket-ready (of detected) | 87.5% | 86.9% |
| False positives | 0 | 0 |
| PQC over-claims | 0 | 0 |
| Holdout recall, matched cells | 78.0% | |
| Overfit gap | -1.6 (95% interval -6.5 to +3.2) | |

The scope and holdout figures in this table apply to this historical run. The scanner linked 27 of 28 libraries to the correct manifest.

Version 2.3.4.3 scored 62.2% recall on the same corpus. The gain is TLS cipher suites, minified JavaScript, compiled Java and native binaries.

Where 2.3.4.5 falls short on that corpus: non-code assets (39 of 66 findings, with IPsec configs the largest in-scope gap), string assembly, reflection and hand-rolled algorithms (12 of 42 Tier 5 findings missed), and SHA3-256, LMS and XMSS, which it does not detect. The benchmark's [findings for this scanner](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark/blob/main/integrations/qci-pqc/FINDINGS.md) list each gap.

The corpus is larger and harder than the v12 corpus the older figures below were taken on, so the two sets of numbers are not comparable. Recall went down between them because the denominator grew, not because the scanner found less.

Quantum Core Institute writes both the scanner and the benchmark. The benchmark publishes the evidence bundle for this run (`evidence/qci-v2.3.4.5`); `python tools/bench.py verify` re-derives the score from the scanner's raw output.

Reproduce, in a checkout of the benchmark, with a private holdout seed:

```bash
QCI_BIN=/path/to/venv/bin/qci-pqc CDXGEN_BIN=/path/to/cbom CBOM_HOLDOUT_SEED=<seed> tools/release_run.sh
```

The golden corpus is `tests/corpus`. The external corpus is the QCI CBOM Benchmark.

## Customer-shaped corpus

`tests/corpus/customer` is code shaped like what operators ship: AES-GCM and RSA-2048 in a payment helper. It is not a copy of the testbench. Add a file here when a customer miss is fixed, so the published numbers move with real code.

## History: v1.1 re-score (testbench v12)

Seed `20261110`. Adapter copied from this repo.

| Metric | Value |
|--------|------:|
| Recall | 72.9% |
| Precision | 100% |
| Parameters | 72.7% |
| Ticket-ready | 61.5% |
| False positives | 0 |
| PQC over-claims | 0 |
| Holdout recall | 85.9% |
| Overfit gap | +2.0 |

Precision and over-claims held. Recall is unchanged from 1.0.

## Artifact corpus (2.0 class)

Separate from the source corpus. Do not add these numbers to source recall.

| Corpus | Expected | Notes |
|--------|----------|-------|
| `tests/corpus/artifacts` | AES in Pay.class, AES in pay.jar, RSA in Sign.class | Strings in compiled files |

Precision gate for this corpus is 1.0. A false positive here fails 2.1.
