import json

from click.testing import CliRunner

from qci_pqc.cli import cli
from qci_pqc.coverage import summary
from qci_pqc.models import QuantumStatus
from qci_pqc.scanner import scan_path


def test_firmware_signing_algorithm_is_resolved_in_signer_scope(tmp_path):
    (tmp_path / "signing-policy.yaml").write_text(
        'signers:\n'
        '  old_devices:\n'
        '    algorithm: "ecdsa-p384" # policy setting\n'
        '    help: |\n'
        '      algorithm: ecdsa-p521\n'
        'unrelated:\n'
        '  algorithm: ecdsa-p521\n'
    )
    matches = [(f.family, f.parameter_set, f.role, f.evidence_line) for f in scan_path(tmp_path)]
    assert matches == [("ECDSA", "P-384", "sign", 3)]


def test_openssl_request_default_bits_are_reported_at_the_effective_setting(tmp_path):
    (tmp_path / "openssl.cnf").write_text(
        '[unrelated]\ndefault_bits = 1024\n'
        '[ req ]\ndefault_bits = 4096\ndefault_bits = 1024 # build default\n'
    )
    results = [f for f in scan_path(tmp_path) if f.family == "RSA"]
    assert [(f.evidence_line, f.parameter_set, f.classical_weak) for f in results] == [(5, "1024", True)]


def test_terraform_kms_resolves_literal_regions_and_preserves_explicit_specs(tmp_path):
    (tmp_path / "providers.tf").write_text(
        'provider "aws" { region = "us-east-1" }\n'
        'provider "aws" {\n'
        '  alias = "china"\n'
        '  region = "cn-north-1"\n'
        '}\n'
    )
    (tmp_path / "keys.tf").write_text(
        'resource "aws_kms_key" "standard" {}\n'
        'resource "aws_kms_key" "china" { provider = aws.china }\n'
        'resource "aws_kms_key" "override" { region = "eu-west-1" }\n'
        'resource "aws_kms_key" "asymmetric" {\n'
        '  customer_master_key_spec = "RSA_2048"\n'
        '}\n'
        'resource "aws_kms_alias" "alias" { target_key_id = aws_kms_key.standard.id }\n'
    )
    findings = list(scan_path(tmp_path))
    assert {(f.family, f.parameter_set, f.evidence_line) for f in findings} == {
        ("AES", "256-GCM", 1), ("SM4", "128", 2), ("AES", "256-GCM", 3), ("RSA", "2048", 5),
    }
    assert not summary()["partial"]


def test_terraform_kms_leaves_unresolved_region_conditional(tmp_path):
    (tmp_path / "keys.tf").write_text(
        'resource "aws_kms_key" "unset" {}\n'
        'resource "aws_kms_key" "dynamic_region" { region = var.region }\n'
        'resource "aws_kms_key" "dynamic_spec" { customer_master_key_spec = var.spec }\n'
        'resource "aws_kms_key" "hmac" { customer_master_key_spec = "HMAC_256" }\n'
    )
    findings = list(scan_path(tmp_path))
    assert [(f.family, f.quantum_status, f.evidence_line) for f in findings] == [
        ("AWS-KMS-Symmetric-Default", QuantumStatus.UNKNOWN, 1),
        ("AWS-KMS-Symmetric-Default", QuantumStatus.UNKNOWN, 2),
    ]
    assert all("Region unresolved" in f.notes for f in findings)


def test_malformed_terraform_in_kms_module_marks_scan_partial(tmp_path):
    (tmp_path / "keys.tf").write_text('resource "aws_kms_key" "key" {\n')
    assert list(scan_path(tmp_path)) == []
    assert summary()["skipped"] == ["keys.tf: Terraform file could not be parsed for KMS inventory"]


def test_terraform_kms_keeps_separate_key_blocks_in_cbom(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "keys.tf").write_text(
        'provider "aws" { region = "us-east-1" }\n'
        'resource "aws_kms_key" "first" {}\n'
        'resource "aws_kms_key" "second" {}\n'
    )
    out = tmp_path / "out"
    result = CliRunner().invoke(cli, ["scan", str(root), "--out", str(out)])

    assert result.exit_code == 0, result.output
    components = json.loads((out / "cbom.json").read_text())["components"]
    aes = [component for component in components if component["name"] == "AES"]
    assert {component["evidence"]["occurrences"][0]["line"] for component in aes} == {2, 3}
    for component in aes:
        assert {"name": "qci:provenance", "value": "config"} in component["properties"]
