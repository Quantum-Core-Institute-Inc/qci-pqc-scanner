# The precision rule

A pattern is not merged unless the negative control passes.

| | |
|--|--|
| The control | `tests/negative/`. Files that must produce zero findings. |
| The test | `tests/test_negative_control.py`. |
| The workflow | `.github/workflows/precision.yml`. It fails the build. |
| A new false positive | Gets a file in `tests/negative/` and a row in `docs/FALSE-POSITIVES.md` before the pattern is loosened. |

This is how precision stays above 99% across two releases. One clean release is a fix. Two is the rule holding.
