# QCI Crypto Inventory 2.8.0

## Checked-in infrastructure TLS

- AWS Terraform listeners report the `ssl_policy` declaration, a value resolved through checked-in locals, or an explicitly unknown value. Minimum TLS versions are recorded for the verified AWS policy names.
- Kubernetes Ingress, Gateway API listeners, and BackendTLSPolicy manifests report TLS settings and certificate references. Unique same-namespace declarations can resolve to their checked-in manifest.
- Envoy static downstream listeners report version bounds, cipher suites, and SDS references per filter chain. Static secrets can resolve within the same configuration. External SDS references remain unknown.
- JSON, HTML, and CycloneDX record resource and policy evidence. Eligible remediation tickets include that evidence and the finding ID alongside application ownership.

The scanner reads files supplied to the scan. Live endpoint negotiation, controller-effective configuration, and deployment-time values require separate evidence. See the [operator guide](docs/OPERATOR.md#terraform-listener-tls-policies) for supported inputs and reference limits.

## Verification

The infrastructure milestone through PR #331 passed all **20 labeled infrastructure cases**. Benchmark 2.6.8 held at **371 of 410** detections (90.5%), **zero crypto false positives**, and **340 benchmark-actionable findings**.
