# Operator & Auditor Guide

## Install and run a scan

Use Python 3.10 or later. The examples use v3.1.2 and run from the folder containing the downloaded wheel. Substitute the exact filename if you choose a different release. Keep the results folder outside the project you scan so later scans do not include their own reports.

### 1. Download and verify the wheel

From [GitHub Releases](https://github.com/Quantum-Core-Institute-Inc/qci-pqc-scanner/releases/latest), download the `.whl` and `SHA256SUMS` from the same release. Compute the wheel's SHA-256 hash and compare it to the line for that exact filename in `SHA256SUMS`. Install the wheel once the hashes match.

On macOS:

```bash
shasum -a 256 qci_pqc_scan-3.0.0-py3-none-any.whl
```

On Linux:

```bash
sha256sum qci_pqc_scan-3.0.0-py3-none-any.whl
```

On Windows PowerShell:

```powershell
Get-FileHash .\qci_pqc_scan-3.0.0-py3-none-any.whl -Algorithm SHA256
```

### 2. Install and scan

The `[x509]` extra enables structured X.509 certificate and key inspection. You can omit it if you only need the base installation. Pip needs access to dependencies during installation unless you already have them locally. After installation the internal scanner runs offline and reads the target files without executing them.

**macOS or Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install "./qci_pqc_scan-3.0.0-py3-none-any.whl[x509]"
qci-pqc --version
qci-pqc scan "/path/to/your/project" --out "./qci-scan-results"
```

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install ".\qci_pqc_scan-3.0.0-py3-none-any.whl[x509]"
.\.venv\Scripts\qci-pqc.exe --version
.\.venv\Scripts\qci-pqc.exe scan "C:\path\to\your\project" --out ".\qci-scan-results"
```

Replace the project path with the directory you want to inspect. The internal adapter is the default. Semgrep, cryptoscan, and qscan require their own locally installed tools if you choose to use them.

### 3. Review the results

Open `qci-scan-results/report.html` in your browser. Start with **Scan visibility** to see which layers and inputs the scanner could inspect. Then review the findings and their evidence locations.

If the command prints `Incomplete scan`, reports can still be available and the exit status is nonzero. Review the exclusions and reasons in `scan-coverage.json`. An incomplete scan describes coverage gaps. Policy gates can also return a nonzero status, with a separate message.

## Outputs

| File | Purpose |
|------|---------|
| `report.html` | Human-readable readiness report |
| `cbom.json` | CycloneDX 1.6 CBOM |
| `scan-coverage.json` | Inspected layers, exclusions, and unresolved infrastructure settings |
| `results.sarif` | SARIF for CI / code scanning |
| `findings.json` | Structured findings |
| `evidence-manifest.json` | SHA-256 hashes for audit evidence |
| `tickets.json` | Optional export of ready remediation tickets (`--tickets`) |

## Compliance workflow

1. Establish a baseline: `--save-baseline baseline.json`
2. Subsequent scans: `--baseline baseline.json` to see new/resolved
3. Document exceptions in `ignore.txt` and pass `--ignore`
4. Attach metadata: `--metadata meta.json` (`owner`, `system`, `data_lifetime`)
5. Archive the entire output directory + `evidence-manifest.json`

## Rules versioning

- Rules live in `src/qci_pqc/scanner.py` (patterns) and `src/qci_pqc/rules/crypto.yml` (Semgrep).
- Version is tracked via the package version in `pyproject.toml`.
- When updating rules, bump the version and re-run the golden corpus.

## Security notes

- The scanner only reads files; it does not execute target code.
- Review findings before acting; pattern matching has false positives.
- Keep the scanner and its dependencies updated.

## What the score means

The readiness score is a summary of what the scanner found in the files it can read. It is not a measure of quantum safety.

| Number | Means | Does not mean |
|--------|-------|----------------|
| Recall 76.6% | Of the 410 known findings in QCI CBOM Benchmark 2.6.6, version 2.3.4.5 reported this share | The other 23.4% of a real repo is safe |
| Precision 100% | Nothing in the negative controls was reported | Every finding is a vulnerability |
| Parameters 92.7% | Of what was detected, the key size, curve, mode or hash was right | The other 7.3% were wrong: they were left blank |
| Ticket-ready 86.9% | The finding has enough detail to open a ticket | The ticket is already approved |
| Holdout 78.0% | On generated code the scanner has not seen, it finds the same share as on the published corpus | It will find hand-rolled crypto |

These figures are for version 2.3.4.5, the last one the benchmark has measured.

String assembly, reflection and hand-rolled algorithms are out of scope; a miss there is expected. Compiled Java, native binaries and minified JavaScript are read from 2.3.4.5 on, within the limits in LIMITATIONS.md.

Read [LIMITATIONS.md](LIMITATIONS.md) before treating a score as coverage.

## Fields operators misread

| Field | Means | Does not mean |
|-------|-------|----------------|
| `parameterSetIdentifier` | The size, curve, or mode on that line | A size guessed from elsewhere in the file |
| `nistQuantumSecurityLevel` 0 | Quantum-vulnerable | Broken or weak classically |
| `qci:riskCategory` | A dashboard label such as DH/ECDH | The algorithm name |
| Recall | Share of the published corpus that was found | Coverage of your repository |
| A new finding in `diff` | Family, file, and parameter were not in the baseline | A line moved |

An exception needs an owner, a reason, and an expiry. An expired exception fails the build even if the finding did not change.

## Source score and artifact score

Do not add them.

| Score | Counts | Does not count |
|-------|--------|----------------|
| Source | Source and config findings | JARs, class files, binaries |
| Artifact | Class pool, JAR, WAR, wheel, image, ELF, PE | Source recall |

A high source score says nothing about the JAR. A high artifact score says nothing about the source. 2.3 prints both and does not blend them.


## What the file is

The product is a crypto inventory. `cbom.json` is a CycloneDX file. It is not a complete bill of materials: it does not say what breaks when you change an algorithm.

## Scan visibility

The HTML report and `scan-coverage.json` include a **Scan visibility** section. In CycloneDX, decode the JSON string in the metadata property `qci:scanVisibility` for the same data. Each layer reports its status and the number of inputs inspected. **Inspected** means the scanner reviewed inputs within its supported scope. **Partially inspected** means it also recorded exclusions or unresolved settings. **Skipped** means the scan recorded an exclusion or did not run an optional adapter. **Unavailable** means there was no applicable input or collector.

Infrastructure entries cite a finding ID, its checked-in path and line, and the source location of a policy value where one was resolved. Exclusions cite the affected path or adapter and the reason. Supplied dependency SBOMs appear with their application scopes. For this file scanner, deployed configuration, live endpoint negotiation, KMS/HSM state, and live identity policy remain unavailable.

## Dependency graph

The dependency graph in `report.html` previews the rows in `graph.json`. Each finding is grouped under the nearest ancestor directory containing a supported package or build manifest. Nested applications use their scan-relative path as the label, so similarly named packages have distinct labels.

`app_path` records the boundary directory (`.` for the scan root). `app_manifest` records the manifest used as evidence and is null when no supported manifest is found. Supported markers cover Node.js, Python, Go, Maven, Gradle, Rust, Ruby, and PHP. A lockfile by itself does not define an application boundary. For supported PyCA `cryptography` calls in Python, a graph row can link the finding to its application's dependency. `library_attribution` records the API, import and call lines, and the dependency manifest. Versions are marked `resolved` when a single version is recorded in the application's Poetry lockfile, `declared` when pinned in the manifest, or `unknown` when version evidence is absent or conflicting. These are source and build records. Running versions require deployment evidence. Standalone dependency inventory rows continue to list libraries separately.

For a single checked-in Python `from … import …` that resolves to a wrapper returning a direct PyCA AES-GCM encrypt or decrypt call, the scanner also reports the operation at the caller. The graph's `python_wrapper` evidence records the caller's import line, wrapper function, implementation path and line, and provider import line. The CBOM includes the implementation location and wrapper import evidence on the finding. Any attached provider version comes from the calling application's dependency records. This trace covers one import hop and leaves conditional provider selection, conflicting modules, and runtime import-path changes unresolved.


The CycloneDX CBOM includes a component for each application boundary. Application dependency entries reference scoped findings and library components. A library with supported attribution uses a `provides` link to the finding. The finding also carries `qci:applicationRef` and, when available, `qci:libraryRef`. The version-bearing library components are scoped to their own application and carry the same version evidence as the graph.

Supply a CycloneDX JSON SBOM for a specific application with `qci-pqc scan ./project --sbom services/billing ./billing.cdx.json`. Repeat `--sbom APPLICATION_DIR FILE` for separate applications and use `.` for the root. The explicit directory selects the application boundary. The SBOM must identify its root in `metadata.component.bom-ref` and list that root's direct dependencies using `dependsOn`. For supported Python calls, a directly referenced PyPI `cryptography` library can provide a version even when the local manifest has only a range or is absent.

A compatible exact version is labeled `supplied`. An exact SBOM version that disagrees with a local pin, lock, or supported version constraint is labeled `conflicting`. Missing, inconsistent, or multiple SBOM versions yield `unknown`. In the last two cases the library is emitted without an exact version. The graph and CBOM preserve the SBOM filename, SHA-256, root reference, and component references. The SBOM describes the scoped input supplied by the operator. Deployed versions require separate evidence. `--supplier-cbom` continues to reconcile crypto inventories.


## OpenSSL builds in filesystem archives

Place a flattened Linux root filesystem tarball under the scan directory. For an ELF executable that imports a versioned OpenSSL ABI, the scan can report the Debian-family package build recorded in the archive. It requires an installed `libssl` package record in `var/lib/dpkg/status`, a matching file in the package ownership list, and one matching ELF library file. The CBOM records the archive, importing executable, ABI, and the package evidence. Missing or conflicting evidence leaves the exact build unknown.

This covers flattened filesystem archives subject to the existing 50 MB extraction limit. Package evidence from layered image archives and verification of a running loader are outside this scope.

## Fields from metadata

| Field | From |
|-------|------|
| `qci:owner` | metadata `owner` |
| `qci:system` | metadata `system` |
| `qci:dataLifetime` | metadata `data_lifetime` |
| `qci:agility` | `config` if the finding came from config, otherwise `code` |

A purl is recorded on a dependency when a version was found. A KMS or HSM label in a file is recorded. The scanner does not call the KMS or the HSM.

The existing flat file remains supported, including legacy lifetime strings such as `10y`. The structured form adds application entries keyed by normalized directories relative to the scan root:

```json
{
  "defaults": {
    "system": "payments",
    "data_lifetime": "7 years"
  },
  "applications": {
    "services/billing": {
      "owner": "billing-team"
    }
  }
}
```

Use a positive whole number followed by `hour`, `day`, `week`, `month`, or `year` (singular or plural) for structured lifetimes. An application entry applies to findings whose `app_path` matches its directory exactly. Each omitted or `null` field falls back to its scan-wide default. If neither entry supplies a value, `findings.json` reports the field as `null`. The `ownership_sources` object gives the JSON Pointer to each value in the supplied metadata file, or `null` when it is missing.


## Remediation ticket readiness

A weak or vulnerable finding becomes eligible for export to `tickets.json` when its owner, system, and data lifetime are all present. Incomplete findings remain in `findings.json` with `ticket_status: pending` and a `missing_ticket_fields` list. The other states are `ready` and `not_applicable`. With `--tickets --json`, the CLI summary gives the number exported and the number pending.


The HTML findings table shows owner, system, lifetime, and ticket readiness. Its ownership fields show the metadata source on hover. The CycloneDX CBOM adds `qci:ticketStatus` and a comma-separated `qci:missingTicketFields` to finding components, including library findings. `qci:findingId` matches the finding ID in `findings.json` and the HTML report. The `qci:ownerSource`, `qci:systemSource`, and `qci:dataLifetimeSource` properties point to populated values in the metadata file.

## Terraform listener TLS policies

The scanner inventories TLS policies on AWS `aws_lb_listener` and `aws_alb_listener` resources when the checked-in listener protocol resolves to HTTPS or TLS. The finding records the resource, `ssl_policy` field, value source and resolution state. Literal values are `declared`. A policy reached through an unambiguous `local` chain in the same module is `resolved`. Omitted and unresolved values are `unknown`.

The scanner records a minimum TLS version only for policy names in its verified AWS mapping. The finding cites the AWS policy table for that protocol. A mapped minimum describes a property of the named policy, and the scanner flags TLS 1.0 and TLS 1.1 as weak. The report does not infer protocol floors from unfamiliar names, substitute provider defaults, read external inputs, or verify a running listener. Terraform JSON and override files are outside this parser's scope and prevent the module's policy values from being resolved.

## Kubernetes and Envoy TLS policies

The structural YAML scan records Ingress TLS Secret references, Gateway API TLS listeners and their certificate references, and BackendTLSPolicy validation settings. Gateway TLS passthrough is recorded as a listener mode. A same-namespace reference can point to one checked-in Secret or CA object with the required certificate field. Resolution identifies the manifest and field; it does not validate the deployment or the certificate chain. Missing, duplicate, cross-namespace, and implementation-specific targets remain unknown.

For Envoy, the scanner reads downstream TLS contexts in static listener filter chains. It reports explicit minimum and maximum versions, configured cipher suite entries, and certificate discovery references. It can link an SDS reference to a unique static secret in the same configuration. External SDS references and unspecified or automatic version bounds remain unknown. Policy-shaped text stored as opaque ConfigMap data is excluded from this TLS inventory.


## Infrastructure evidence in remediation tickets

Infrastructure findings inherit ownership from the same application boundary shown in the dependency graph. The JSON and CBOM carry the resource, field, policy or reference, resolution, and available source locations. The HTML Findings table shows those details alongside ownership and missing ticket fields.

When a weak or vulnerable infrastructure finding has all three required ownership fields, its ticket description includes the finding ID, resource and field, policy or reference, and supporting locations. Match that ID to `findings.json`, the HTML table, or the CBOM property `qci:findingId`. Pending findings remain in the inventory with their missing fields.

## Import and reconcile

Read a CycloneDX CBOM another tool produced and compare it with the scan.

| Set | What it means |
|-----|---------------|
| Both | The scanner and the imported CBOM agree. |
| Only in the scan | Found in the files, not declared. |
| Only in the import | Declared, not found in the files. |

A difference is a question, not a finding. An imported CBOM is a claim. The scan is what the files contain.

A finding also names the library whose manifest is nearest, so a use is tied to the dependency that provides it.

## Summary, diff, and deadlines

| Output | What it says |
|--------|--------------|
| One-page summary | Vulnerable count, the nearest deadline, and what is unassigned. |
| Scan diff | New, resolved, and unchanged since the last scan. |
| Deadline | RSA and elliptic curve are deprecated after 2030. |
| Owner | A finding with no owner says unassigned. |
| Version | A library with no version says unknown. |

An expired exception fails the build.

## Expiry, change type, and controls

| Output | What it says |
|--------|--------------|
| Expiry alert | A certificate expiring within 90 days is flagged. |
| Change type | Config, source, or artifact. A config change does not need a release. |
| NIST control | RSA and elliptic curve map to IR 8547. MD5, SHA-1, and DES map to SP 800-131A. |
| Scan gaps | What the scan did not read, with the reason. Empty says none. |

## Migration, coverage, and effort

| Output | What it says |
|--------|--------------|
| Migration path | RSA says ML-KEM-768 or ML-DSA-65. A post-quantum family has no path. |
| Coverage | Scanned over scanned plus skipped. Empty is zero. |
| Effort | Config is one day. Source is 30. Artifact is 14. |
| Quantum level | Classical is none. Post-quantum is named. |
| Remediation | Present in the baseline and absent now. |
| NIST level | ML-KEM is 3. LMS is 5. Classical is zero. |
| Harvest-now-decrypt-later | Data that outlives the deadline. |
