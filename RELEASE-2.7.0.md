# QCI Crypto Inventory 2.7.0

## Ownership and ticket readiness

- Use scan-wide defaults and per-application values for owner, system, and data lifetime. Existing flat metadata files remain supported.
- Track where each value comes from and show missing values and ticket readiness in the JSON findings, HTML report, and CycloneDX CBOM.
- Export a weak or vulnerable finding to `tickets.json` when all three ownership fields are present. Incomplete findings remain visible in the inventory with the exact missing fields. A scan with no ownership metadata can produce an empty ticket export.
- Pattern finding IDs include the scan-relative path and line, so earlier non-reproducible finding IDs can change.

See the [operator guide](docs/OPERATOR.md#fields-from-metadata) for the metadata format and [ticket readiness](docs/OPERATOR.md#remediation-ticket-readiness) for the export rule.

## Benchmark 2.6.8

The ownership milestone through PR #327 retained **371 of 410** detections (90.5%) with **zero crypto false positives**. The benchmark's actionability metric continued to count **340 ticket-ready findings** under its own rubric. The scanner's remediation ticket export uses the ownership rule documented above.
