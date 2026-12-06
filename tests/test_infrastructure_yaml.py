import json

from click.testing import CliRunner

from qci_pqc.cli import cli
from qci_pqc.scanner import scan_path


def test_kubernetes_tls_keeps_resource_boundaries_and_checks_local_references(tmp_path):
    (tmp_path / "resources.yaml").write_text("""\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: store, namespace: edge}
spec:
  tls: [{secretName: edge-cert}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: gateway, namespace: edge}
spec:
  listeners:
    - name: admin
      protocol: HTTPS
      tls:
        mode: Terminate
        certificateRefs:
          - name: edge-cert
          - name: edge-cert
            namespace: another
    - name: tcp
      protocol: TLS
      tls: {mode: Passthrough}
    - name: clear
      protocol: HTTP
---
apiVersion: gateway.networking.k8s.io/v1
kind: BackendTLSPolicy
metadata: {name: store-upstream, namespace: edge}
spec:
  targetRefs: [{group: "", kind: Service, name: store}]
  validation:
    hostname: store.example.invalid
    caCertificateRefs: [{kind: ConfigMap, name: store-ca}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: explanatory-example, namespace: edge}
data:
  example: |
    tls_minimum_protocol_version: TLSv1_0
""")
    (tmp_path / "references.yml").write_text("""\
apiVersion: v1
kind: Secret
metadata: {name: edge-cert, namespace: edge}
type: kubernetes.io/tls
data:
  tls.crt: placeholder
---
apiVersion: v1
kind: Secret
metadata: {name: edge-cert, namespace: another}
type: kubernetes.io/tls
data:
  tls.crt: placeholder
---
apiVersion: v1
kind: ConfigMap
metadata: {name: store-ca, namespace: edge}
data:
  ca.crt: placeholder
""")
    findings = [f for f in scan_path(tmp_path) if f.evidence_path == "resources.yaml"]
    assert len(findings) == 5
    policies = {f.tls_policy.reference or f.tls_policy.resource: f.tls_policy for f in findings}
    assert policies["Secret/edge/edge-cert"].reference_resolution == "resolved"
    assert policies["Secret/edge/edge-cert"].value_path == "references.yml"
    assert all("matches references.yml:" in f.notes for f in findings if f.tls_policy.reference == "Secret/edge/edge-cert")
    assert policies["Secret/another/edge-cert"].reference_resolution == "unknown"
    assert policies["Gateway/edge/gateway#tcp"].mode == "Passthrough"
    assert policies["Gateway/edge/gateway#tcp"].minimum_tls_version is None
    assert not any("#clear" in policy.resource for policy in policies.values())
    backend = policies["ConfigMap/edge/store-ca"]
    assert backend.reference_resolution == "resolved"
    assert backend.validation_hostname == "store.example.invalid"
    assert backend.targets == ("Service/edge/store",)
    assert any(f.tls_policy.resource == "Ingress/edge/store" for f in findings)


def test_envoy_exports_independent_chain_policies_and_resolves_static_sds(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "envoy.yaml").write_text("""\
static_resources:
  secrets:
    - name: local-cert
      tls_certificate:
        certificate_chain: {filename: /fixture.crt}
        private_key: {filename: /fixture.key}
  listeners:
    - name: shared
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context:
                tls_params:
                  tls_minimum_protocol_version: TLSv1_0
                  cipher_suites:
                    - ECDHE-RSA-AES128-SHA
                tls_certificate_sds_secret_configs:
                  - name: local-cert
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context:
                tls_params:
                  tls_maximum_protocol_version: TLSv1_3
                tls_certificate_sds_secret_configs:
                  - name: remote-cert
                    sds_config:
                      path_config_source: {path: /outside.yaml}
""")
    out = tmp_path / "out"
    result = CliRunner().invoke(cli, ["scan", str(source), "--out", str(out), "--reproducible"])
    assert result.exit_code == 0, result.output
    findings = json.loads((out / "findings.json").read_text())
    assert len(findings) == 6
    context = [f["tls_policy"] for f in findings]
    assert {x["resource"] for x in context} == {"Listener/shared#filter_chains[0]", "Listener/shared#filter_chains[1]"}
    assert [x["minimum_tls_version"] for x in context if x["minimum_tls_version"]] == ["TLSv1.0"]
    assert [x["maximum_tls_version"] for x in context if x["maximum_tls_version"]] == ["TLSv1.3"]
    [suite] = [x for x in context if x["cipher_suite"]]
    assert suite["policy"] == "ECDHE-RSA-AES128-SHA"
    assert suite["cipher_suite"] == "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
    by_ref = {x["reference"]: x for x in context if x["reference"]}
    assert by_ref["local-cert"]["resolution"] == "resolved"
    assert by_ref["local-cert"]["value_path"] == "envoy.yaml"
    assert by_ref["remote-cert"]["resolution"] == "unknown"
    for finding in findings:
        assert finding["family"] != "X509-Cert"

    bom = json.loads((out / "cbom.json").read_text())
    assert any(c["cryptoProperties"]["protocolProperties"].get("cipherSuites") == [
        {"name": suite["cipher_suite"]},
    ] for c in bom["components"])
    assert all("version" not in c["cryptoProperties"]["protocolProperties"] for c in bom["components"])
    report = (out / "report.html").read_text()
    assert "Maximum TLSv1.3" in report and "Reference resolved" in report


def test_duplicate_checked_in_certificate_targets_remain_unknown(tmp_path):
    (tmp_path / "ingress.yaml").write_text("""\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: edge}
spec:
  tls: [{secretName: common}]
""")
    for name in ("first", "second"):
        (tmp_path / f"{name}.yaml").write_text("""\
apiVersion: v1
kind: Secret
metadata: {name: common}
type: kubernetes.io/tls
data: {tls.crt: placeholder}
""")
    [entry] = [f.tls_policy for f in scan_path(tmp_path) if f.tls_policy]
    assert entry.reference_resolution == "unknown"
    assert "Multiple" in entry.reason
