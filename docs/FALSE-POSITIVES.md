# False positives

Precision is the gate. A finding that is wrong is worse than one that is missing.

## How to name one

| Field | What |
|-------|------|
| File | The path. |
| Line | The line. |
| Family reported | What the scanner said. |
| Why it is wrong | Comment, string, wrong family, or a pattern that is too wide. |

## The ten

Not yet named. The 2.3.5 run reported ten and did not list them. When the benchmark writes them out, each gets a row here and a file in `tests/negative/`.

| # | File | Line | Family | Class |
|---|------|------|--------|-------|
| 1 | nginx ssl_protocols TLSv1.3 | | TLS-1.0 | Pattern too wide. Matched TLSv1 inside TLSv1.3. |
| 2 | BEGIN CERTIFICATE | | Private-Key | Wrong family. A certificate is not a private key. |
| 3 | ML-DSA certificate | | DSA | Pattern too wide. Matched dsa inside ml-dsa. |
| 4 | require("node:crypto") | | Node-crypto | An import, not an algorithm. |
| 5 | a PQC library name | | PQC-Dependency | A dependency, not a use. |

## The rule

A pattern is not added unless `tests/test_negative_control.py` passes. The precision workflow enforces it.
