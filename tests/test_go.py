from pathlib import Path
from qci_pqc.scanner import scan_path
def test_go_tier1():
    families = {f.family for f in scan_path(Path("tests/fixtures/go"))}
    assert {"RSA", "SHA-256", "AES"} <= families


def test_go_single_des_does_not_imply_triple_des(tmp_path):
    (tmp_path / "main.go").write_text(
        'package main\n'
        'import "crypto/des"\n'
        'func seal(key []byte) {\n'
        '    block, _ := des.NewCipher(key)\n'
        '    cipher.NewCBCEncrypter(block, iv)\n'
        '}\n'
    )
    des_families = {
        (f.family, f.parameter_set, f.evidence_line, f.classical_weak)
        for f in scan_path(tmp_path)
        if f.family in {"DES", "3DES"}
    }
    assert des_families == {("DES", "CBC", 4, True)}


def test_go_triple_des_preserves_calls_and_function_values_through_alias(tmp_path):
    (tmp_path / "main.go").write_text(
        'package main\n'
        'import (\n'
        '    legacy "crypto/des"\n'
        ')\n'
        'var factory = legacy.NewTripleDESCipher\n'
        'func seal(key []byte) {\n'
        '    block, _ := legacy.NewTripleDESCipher(key)\n'
        '    cipher.NewCBCEncrypter(block, iv)\n'
        '}\n'
    )
    des_families = [(f.family, f.evidence_line, f.classical_weak) for f in scan_path(tmp_path)
                    if f.family in {"DES", "3DES"}]
    assert des_families == [("3DES", 5, True), ("3DES", 7, True)]


def test_go_des_requires_a_real_standard_library_selector(tmp_path):
    (tmp_path / "unused.go").write_text(
        'package main\n'
        'import _ "crypto/des"\n'
        'import des "example.com/demo"\n'
        'var a = des.NewCipher(key)\n'
        'var b = des.NewTripleDESCipher(key)\n'
    )
    (tmp_path / "noncode.go").write_text(
        'package example\n'
        'import "crypto/des"\n'
        '// des.NewCipher(key)\n'
        'var text = `des.NewTripleDESCipher(key)`\n'
    )
    assert not any(f.family in {"DES", "3DES"} for f in scan_path(tmp_path))
