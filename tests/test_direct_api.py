from qci_pqc.models import QuantumStatus
from qci_pqc.scanner import scan_path


def test_node_named_hash_imports_preserve_call_lines(tmp_path):
    (tmp_path / "example.cjs").write_text(
        '// Crypto imports\n'
        'const {\n'
        '  createHash: digest\n'
        '} = require("node:crypto");\n'
        '\n'
        'function tag() {\n'
        '    return digest("md5");\n'
        '}\n'
    )
    (tmp_path / "example.mjs").write_text(
        'import { createHash } from "crypto";\n'
        'const digest = createHash("md5");\n'
    )
    hits = {(f.evidence_path, f.evidence_line, f.role, f.quantum_status) for f in scan_path(tmp_path) if f.family == "MD5"}
    assert hits == {
        ("example.cjs", 7, "hash", QuantumStatus.WEAK),
        ("example.mjs", 2, "hash", QuantumStatus.WEAK),
    }


def test_node_skips_shadowed_calls_and_non_code(tmp_path):
    (tmp_path / "negative.js").write_text(
        'const { createHash } = require("node:crypto");\n'
        'function tag(createHash) { return createHash("md5"); }\n'
        'mock.createHash("md5");\n'
        '// createHash("md5");\n'
        '/*\ncreateHash("md5");\n*/\n'
        'const help = `createHash("md5")`;\n'
    )
    assert not any(f.family == "MD5" for f in scan_path(tmp_path))


def test_dotnet_one_shot_hashing_and_hmac_construction(tmp_path):
    (tmp_path / "Program.cs").write_text(
        'using System.Security.Cryptography;\n'
        'var a = MD5.HashData(data);\n'
        'var b = SHA256.HashData(data);\n'
        'using var mac = new HMACSHA256(key);\n'
    )
    hits = {
        (f.family, f.parameter_set, f.evidence_line, f.quantum_status)
        for f in scan_path(tmp_path)
    }
    assert ("MD5", "MD5", 2, QuantumStatus.WEAK) in hits
    assert ("SHA-256", "SHA-256", 3, QuantumStatus.SAFE_SYMMETRIC) in hits
    assert ("HMAC", "SHA-256", 4, QuantumStatus.SAFE_SYMMETRIC) in hits


def test_dotnet_ignores_lookalikes_but_accepts_qualified_call(tmp_path):
    (tmp_path / "Program.cs").write_text(
        'using System.Security.Cryptography;\n'
        'using MD5 = Example.MD5;\n'
        'var fake = MD5.HashData(data);\n'
        'var wrong = Other.SHA256.HashData(data);\n'
        'var text = "SHA256.HashData(data)";\n'
        'var actual = global::System.Security.Cryptography.MD5.HashData(data);\n'
    )
    hits = {(f.family, f.evidence_line) for f in scan_path(tmp_path)}
    assert not ({("MD5", 3), ("SHA-256", 4), ("SHA-256", 5)} & hits)
    assert ("MD5", 6) in hits


def test_openssl_ed25519_keygen_uses_the_actual_algorithm_argument(tmp_path):
    (tmp_path / "keys.c").write_text(
        '#include <openssl/evp.h>\n'
        'EVP_PKEY *key = EVP_PKEY_Q_keygen(\n'
        '    NULL, "provider=default,label=example", "ED25519");\n'
        'EVP_PKEY *other = EVP_PKEY_Q_keygen(NULL, "ED25519", "X25519");\n'
        '/* EVP_PKEY_Q_keygen(NULL, NULL, "ED25519"); */\n'
        'const char *example = "EVP_PKEY_Q_keygen(NULL, NULL, \\"ED25519\\")";\n'
    )
    hits = [
        (f.evidence_line, f.role, f.quantum_status)
        for f in scan_path(tmp_path)
        if f.family == "Ed25519"
    ]
    assert hits == [(2, "keygen", QuantumStatus.VULNERABLE)]
