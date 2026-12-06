import json

from click.testing import CliRunner

from qci_pqc.cli import cli
from qci_pqc.scanner import scan_path


def _selections(root):
    return [
        (f.evidence_line, f.parameter_set, f.role)
        for f in scan_path(root)
        if f.source_scanner == "qci-node-cipher"
    ]


def test_node_aes_aliases_and_object_fields_are_reported_at_calls(tmp_path):
    (tmp_path / "keys.cjs").write_text(
        'const { createCipheriv: seal, createDecipheriv: open } = require("node:crypto");\n'
        'const suite = {"old": "aes-192-cbc", current: "aes-256-ctr"};\n'
        'const unused = {algorithm: "aes-128-gcm"};\n'
        'seal(suite["old"], key, iv);\n'
        'open(suite.current, key, iv);\n'
    )
    assert _selections(tmp_path) == [(4, "192-CBC", "encrypt"), (5, "256-CTR", "decrypt")]


def test_typescript_aes_template_resolves_immutable_size_and_mode(tmp_path):
    (tmp_path / "keys.ts").write_text(
        'import * as node from "node:crypto";\n'
        'const size: number = 256;\n'
        'const mode: string = "GCM";\n'
        'node.createCipheriv(\n'
        '    `aes-${size}-${mode}`, key, iv);\n'
    )
    assert _selections(tmp_path) == [(4, "256-GCM", "encrypt")]


def test_wrapper_uses_explicit_argument_and_default_only_when_omitted(tmp_path):
    (tmp_path / "wrapper.ts").write_text(
        'import { createCipheriv } from "node:crypto";\n'
        'function seal(codec: string = "aes-128-ecb") {\n'
        '    return createCipheriv(codec, key, iv);\n'
        '}\n'
        'seal("aes-256-ctr");\n'
        'seal(runtime);\n'
        'seal();\n'
    )
    assert _selections(tmp_path) == [(5, "256-CTR", "encrypt"), (3, "128-ECB", "encrypt")]


def test_aes_resolver_does_not_guess_mutated_or_shadowed_values(tmp_path):
    (tmp_path / "negative.ts").write_text(
        'import { createCipheriv as seal } from "node:crypto";\n'
        'const mutable = {mode: "aes-128-ctr"};\n'
        'mutable.mode = input;\n'
        'seal(mutable.mode, key, iv);\n'
        'const escaped = {mode: "aes-128-ctr"};\n'
        'mutate(escaped);\n'
        'seal(escaped.mode, key, iv);\n'
        'const readonly = {mode: "aes-128-ctr"};\n'
        'function fake(seal: any) { seal(readonly.mode, key, iv); }\n'
        'function wrapped(algorithm: string = "aes-128-ctr") {\n'
        '    return seal(algorithm, key, iv);\n'
        '}\n'
        'wrapped(input);\n'
        'const stringExample = `seal("aes-128-ctr", key, iv)`;\n'
        '// seal("aes-128-ctr", key, iv);\n'
    )
    assert _selections(tmp_path) == []


def test_cli_keeps_distinct_modes_and_exports_decrypt_role(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "crypto.js").write_text(
        'const { createCipheriv, createDecipheriv } = require("crypto");\n'
        'createCipheriv("aes-128-cbc", key, iv);\n'
        'createDecipheriv("aes-256-ctr", key, iv);\n'
    )
    output = tmp_path / "out"
    result = CliRunner().invoke(cli, ["scan", str(source), "--out", str(output)])
    assert result.exit_code == 0, result.output
    bom = json.loads((output / "cbom.json").read_text())
    params = [c["cryptoProperties"]["algorithmProperties"] for c in bom["components"] if c["name"] == "AES"]
    assert [(p["parameterSetIdentifier"], p["mode"], p["cryptoFunctions"]) for p in params] == [
        ("128", "cbc", ["encrypt"]),
        ("256", "ctr", ["decrypt"]),
    ]
