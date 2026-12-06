import json

from click.testing import CliRunner

from qci_pqc.cli import cli


def test_infrastructure_evidence_and_remediation_across_reports(tmp_path):
    project = tmp_path / "project"
    for name in ("payments", "edge"):
        app = project / "services" / name
        app.mkdir(parents=True)
        (app / "pyproject.toml").write_text(f"[project]\nname = '{name}'\n")
    payments = project / "services" / "payments"
    edge = project / "services" / "edge"
    legacy = "ELBSecurityPolicy-2016-08"
    (payments / "listener.tf").write_text("""\
resource "aws_lb_listener" "public" {
  protocol = "HTTPS"
  ssl_policy = local.edge_policy
}
""")
    (payments / "policy.tf").write_text(f'locals {{\n  edge_policy = "{legacy}"\n}}\n')
    (payments / "ingress.yaml").write_text("""\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: payments, namespace: demo}
spec:
  tls: [{secretName: outside}]
""")
    (edge / "envoy.yaml").write_text("""\
static_resources:
  listeners:
    - name: public-edge
      default_filter_chain:
        transport_socket:
          name: envoy.transport_sockets.tls
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
            common_tls_context:
              tls_params:
                tls_minimum_protocol_version: TLSv1_""" + "0\n")
    metadata = tmp_path / "ownership.json"
    metadata.write_text(json.dumps({
        "defaults": {"system": "customer-platform", "data_lifetime": "7 years"},
        "applications": {"services/payments": {"owner": "payments-team"}},
    }))
    out = tmp_path / "out"
    result = CliRunner().invoke(cli, [
        "scan", str(project), "--metadata", str(metadata), "--out", str(out),
        "--tickets", "--json", "--reproducible",
    ])
    assert result.exit_code == 0, result.output
    findings = json.loads((out / "findings.json").read_text())
    assert len(findings) == 3
    by_resource = {f["tls_policy"]["resource"]: f for f in findings}
    ready = by_resource["aws_lb_listener.public"]
    pending = by_resource["Listener/public-edge"]
    ingress = by_resource["Ingress/demo/payments"]

    assert ready["app_path"] == "services/payments"
    assert ready["owner"] == "payments-team"
    assert ready["ownership_sources"]["owner"] == "/applications/services~1payments/owner"
    assert ready["ticket_status"] == "ready"
    assert ready["tls_policy"]["resolution"] == "resolved"
    assert ready["tls_policy"]["value_path"] == "services/payments/policy.tf"
    assert ready["tls_policy"]["value_line"] == 2
    assert pending["ticket_status"] == "pending"
    assert pending["missing_ticket_fields"] == ["owner"]
    assert ingress["tls_policy"]["reference_resolution"] == "unknown"
    assert ingress["ticket_status"] == "not_applicable"

    cbom = json.loads((out / "cbom.json").read_text())
    properties = [
        {p["name"]: p["value"] for p in c.get("properties", [])}
        for c in cbom["components"]
    ]
    by_id = {p["qci:findingId"]: p for p in properties if "qci:findingId" in p}
    for finding in findings:
        props = by_id[finding["id"]]
        policy = finding["tls_policy"]
        assert props["qci:infrastructureResource"] == policy["resource"]
        assert props["qci:infrastructureField"] == policy["field"]
        assert props["qci:policyResolution"] == policy["resolution"]
        assert props["qci:ticketStatus"] == finding["ticket_status"]
        assert props["qci:missingTicketFields"] == ",".join(finding["missing_ticket_fields"])
        assert props["qci:owner"] == (finding["owner"] or "")
        assert props["qci:system"] == finding["system"]
        assert props["qci:dataLifetime"] == finding["data_lifetime"]
    assert by_id[ready["id"]]["qci:policyValuePath"] == "services/payments/policy.tf"
    assert by_id[ready["id"]]["qci:policyValueLine"] == "2"

    report = (out / "report.html").read_text()
    [ticket] = json.loads((out / "tickets.json").read_text())
    for detail in (
        "aws_lb_listener.public.ssl_policy",
        f"Policy {legacy} (resolved)",
        "Reference (local.edge_policy)",
        "Value source services/payments/policy.tf:2",
        "Minimum TLSv1.0",
        ready["tls_policy"]["protocol_source"],
    ):
        assert detail in report
        assert detail in ticket["description"]
    assert "aws_lb_listener.public" in ticket["summary"]
    assert f'Finding {ready["id"]}' in ticket["description"]
    assert "Pending · Missing owner" in report
    assert [ticket[field] for field in ("owner", "system", "data_lifetime")] == [
        ready[field] for field in ("owner", "system", "data_lifetime")
    ]
    assert json.loads(result.stdout)["tickets"] == {"exported": 1, "pending": 1}
