import json

from click.testing import CliRunner

from qci_pqc.cli import cli
from qci_pqc.scanner import scan_path


LEGACY = "ELBSecurityPolicy-2016-08"
MODERN = "ELBSecurityPolicy-TLS13-1-2-2021-06"


def listener(name, policy=None, *, protocol="HTTPS", resource="aws_lb_listener"):
    header = f'resource "{resource}" "{name}" {{\n  protocol = "{protocol}"\n'
    return header + (f"  ssl_policy = {policy}\n" if policy is not None else "") + "}\n"


def test_terraform_tls_policy_inventory_and_exports(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "listeners.tf").write_text(
        listener("legacy", json.dumps(LEGACY))
        + listener("modern", json.dumps(MODERN))
        + listener("resolved", "local.policy_alias", resource="aws_alb_listener")
        + listener("external", "var.listener_policy")
        + listener("omitted")
        + listener("http", json.dumps(LEGACY), protocol="HTTP")
        + listener("unmapped", '"ELBSecurityPolicy-TLS13-example"')
        + f'# ssl_policy = "{MODERN}"\n'
        + f'locals {{ example = "ssl_policy: {LEGACY}" }}\n'
    )
    (root / "policy.tf").write_text(f'locals {{\n  policy_alias = local.edge_policy\n  edge_policy = "{MODERN}"\n}}\n')
    out = tmp_path / "results"
    result = CliRunner().invoke(cli, ["scan", str(root), "--out", str(out), "--reproducible"])
    assert result.exit_code == 0, result.output
    findings = json.loads((out / "findings.json").read_text())
    policies = {f["tls_policy"]["resource"]: f for f in findings if "tls_policy" in f}
    assert set(policies) == {
        "aws_lb_listener.legacy", "aws_lb_listener.modern", "aws_alb_listener.resolved",
        "aws_lb_listener.external", "aws_lb_listener.omitted", "aws_lb_listener.unmapped",
    }

    def evidence(resource):
        return policies[resource]["tls_policy"]

    legacy = evidence("aws_lb_listener.legacy")
    assert (legacy["resolution"], legacy["policy"], legacy["minimum_tls_version"]) == ("declared", LEGACY, "TLSv1.0")
    assert legacy["field"] == "ssl_policy" and legacy["value_line"] == 3
    assert legacy["protocol_source"].endswith("/application/describe-ssl-policies.html")
    assert policies["aws_lb_listener.legacy"]["status"] == "weak"
    assert evidence("aws_lb_listener.modern")["minimum_tls_version"] == "TLSv1.2"
    assert policies["aws_lb_listener.modern"]["status"] == "unknown"

    resolved = evidence("aws_alb_listener.resolved")
    assert (resolved["resolution"], resolved["reference"], resolved["policy"]) == ("resolved", "local.policy_alias", MODERN)
    assert (resolved["value_path"], resolved["value_line"]) == ("policy.tf", 3)
    assert policies["aws_alb_listener.resolved"]["path"] == "listeners.tf"
    assert evidence("aws_lb_listener.external")["reference"] == "var.listener_policy"
    for name in ("external", "omitted"):
        unknown = evidence(f"aws_lb_listener.{name}")
        assert unknown["resolution"] == "unknown" and unknown["policy"] is None
        assert unknown["reason"] and unknown["minimum_tls_version"] is None
    assert evidence("aws_lb_listener.unmapped")["resolution"] == "declared"
    assert evidence("aws_lb_listener.unmapped")["minimum_tls_version"] is None

    cbom = json.loads((out / "cbom.json").read_text())
    for component in cbom["components"]:
        if component["name"] != "AWS-ELB-TLS-Policy":
            continue
        props = {p["name"]: p["value"] for p in component["properties"]}
        expected = evidence(props["qci:infrastructureResource"])
        assert props["qci:infrastructureField"] == "ssl_policy"
        assert props["qci:policyResolution"] == expected["resolution"]
        assert props.get("qci:tlsMinimumVersion") == expected["minimum_tls_version"]
        assert props["qci:provenance"] == "config"
        assert component["cryptoProperties"] == {"assetType": "protocol", "protocolProperties": {"type": "tls"}}
    report = (out / "report.html").read_text()
    assert "aws_lb_listener.legacy.ssl_policy" in report
    assert "Minimum TLSv1.0" in report
    assert "var.listener_policy" in report


def test_local_cycles_ambiguity_and_other_modules_do_not_resolve(tmp_path):
    (tmp_path / "listeners.tf").write_text(
        listener("cycle", "local.cycle_a") + listener("ambiguous", "local.repeated")
        + listener("isolated", "local.other_module")
    )
    (tmp_path / "locals.tf").write_text(
        f'locals {{ cycle_a = local.cycle_b }}\nlocals {{ cycle_b = local.cycle_a }}\n'
        f'locals {{ repeated = "{MODERN}" }}\nlocals {{ repeated = "{LEGACY}" }}\n'
    )
    child = tmp_path / "other"
    child.mkdir()
    (child / "locals.tf").write_text(f'locals {{ other_module = "{MODERN}" }}\n')
    policies = [f.tls_policy for f in scan_path(tmp_path) if f.tls_policy]
    assert len(policies) == 3
    assert all(p.resolution == "unknown" and p.policy is None for p in policies)


def test_terraform_override_prevents_a_policy_claim(tmp_path):
    (tmp_path / "listener.tf").write_text(listener("edge", json.dumps(LEGACY), protocol="TLS"))
    (tmp_path / "settings_override.tf").write_text(listener("edge", json.dumps(MODERN), protocol="TLS"))
    [policy] = [f.tls_policy for f in scan_path(tmp_path) if f.tls_policy]
    assert policy.listener_protocol == "TLS"
    assert policy.resolution == "unknown" and policy.minimum_tls_version is None
    assert "unsupported" in policy.reason


def test_expanded_aws_policy_floors_for_both_listener_protocols(tmp_path):
    examples = {
        "tls10": ("ELBSecurityPolicy-TLS13-1-0-PQ-2025-09", "TLSv1.0", True),
        "tls11": ("ELBSecurityPolicy-TLS-1-1-2017-01", "TLSv1.1", True),
        "tls12": ("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", "TLSv1.2", False),
        "tls13": ("ELBSecurityPolicy-TLS13-1-3-2021-06", "TLSv1.3", False),
        "unmapped": ("ELBSecurityPolicy-TLS13-1-3-PQ-example", None, False),
    }
    protocols = {"HTTPS": "application", "TLS": "network"}
    (tmp_path / "listeners.tf").write_text("".join(
        listener(f"{protocol}_{name}", json.dumps(policy), protocol=protocol)
        for protocol in protocols for name, (policy, _, _) in examples.items()
    ))
    findings = {f.tls_policy.resource: f for f in scan_path(tmp_path) if f.tls_policy}
    assert len(findings) == len(examples) * len(protocols)
    for protocol, service in protocols.items():
        for name, (policy, floor, weak) in examples.items():
            finding = findings[f"aws_lb_listener.{protocol}_{name}"]
            evidence = finding.tls_policy
            assert (evidence.policy, evidence.minimum_tls_version, finding.classical_weak) == (policy, floor, weak)
            if floor:
                assert evidence.protocol_source.endswith(f"/{service}/describe-ssl-policies.html")
            else:
                assert evidence.protocol_source is None
