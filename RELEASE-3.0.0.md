# QCI Crypto Inventory 3.0.0

## Scan visibility

- HTML, scan coverage JSON, and CycloneDX show which evidence layers were inspected, partially inspected, skipped, or unavailable.
- Infrastructure findings cite checked-in policy locations. The report lists inputs it skipped and settings it could not resolve.
- Deployed infrastructure, live TLS negotiation, KMS/HSM state, and live identity policy remain unavailable to the file scanner. See the [operator guide](docs/OPERATOR.md#scan-visibility).

## Application and TLS evidence

- The scanner traces supported PyCA AES-GCM calls through one statically resolvable Python wrapper and reports evidence for each calling application.
- An optional application-scoped CycloneDX SBOM can supply a directly referenced PyCA dependency version. Conflicting evidence leaves the version unset.
- Terraform listener findings now report the documented minimum TLS version for 17 exact AWS policy names verified for both Application and Network Load Balancers. TLS 1.0 and 1.1 are flagged as weak. The recorded minimum describes a named policy in checked-in configuration. [AWS ALB policy table](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html#tls-security-policies) · [AWS NLB policy table](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html#tls-security-policies)

## Verification

Benchmark 2.6.8 held at **371/410 detections (90.5% recall)** with **zero false positives**. The separate public attribution suite reported **5/5 library links**, **4/4 version evidence cases**, **2/2 wrapper evidence cases**, and **9/9 infrastructure policy cases**. The frozen reviewer bundle verified one known library/version and wrapper, one unresolved provider with no unsupported link, and one correct policy.
