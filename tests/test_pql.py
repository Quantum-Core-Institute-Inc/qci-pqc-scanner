from click.testing import CliRunner
from qci_pqc.pql import pql

def test_pql_help():
    result = CliRunner().invoke(pql, ["--help"])
    assert result.exit_code == 0
    assert "scan" in result.output
    assert "diff" in result.output
    assert "gate" in result.output


def test_pql_scan_json(tmp_path):
    import json

    source = tmp_path / "src"
    source.mkdir()
    output = tmp_path / "out"
    baseline = tmp_path / "baseline.json"
    result = CliRunner().invoke(pql, [
        "scan", str(source), "--out", str(output), "--save-baseline", str(baseline), "--json",
    ])

    assert result.exit_code == 0, result.output
    summary = json.loads(result.stdout)
    assert summary["findings"] == 0
    assert summary["baseline"] == str(baseline)
    assert baseline.is_file()
    assert (output / "cbom.json").is_file()


def test_pql_gate_fails_on_partial_scan(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "broken.jar").write_bytes(b"truncated")
    policy = tmp_path / "policy.json"
    policy.write_text('{"fail_on": ["vulnerable"]}')

    result = CliRunner().invoke(pql, ["gate", str(source), "--policy", str(policy)])

    assert result.exit_code == 1
    assert "Violations: 0" in result.stdout
    assert "Incomplete scan" in result.stderr
    assert "broken.jar" in result.stderr
