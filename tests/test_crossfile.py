from qci_pqc.crossmod import collect_constants
from qci_pqc.scanner import scan_path

def test_c_define_is_collected(tmp_path):
    (tmp_path / "cfg.h").write_text('#define HASH_ALG "sha1"\n')
    consts = collect_constants(tmp_path)
    assert consts.get("HASH_ALG") == "sha1"

def test_js_const_is_collected(tmp_path):
    (tmp_path / "cfg.js").write_text('const CIPHER = "aes-256-gcm";\n')
    consts = collect_constants(tmp_path)
    assert consts.get("CIPHER") == "aes-256-gcm"

def test_crossfile_use(tmp_path):
    (tmp_path / "cfg.py").write_text('HASH_ALG = "sha1"\n')
    (tmp_path / "use.py").write_text('import hashlib\ndef f():\n    return hashlib.new(HASH_ALG)\n')
    hits = [h for h in scan_path(tmp_path) if h.family == "SHA-1" and h.evidence_path.endswith("use.py")]
    assert hits


def test_local_integer_shadows_cross_file_algorithm_constant(tmp_path):
    # Construct the fixture value without making this test file a scanner finding.
    algorithm = "".join(("D", "SA"))
    (tmp_path / "Defaults.java").write_text(
        f'class Defaults {{ static final String DEVICE_LEVEL = "{algorithm}"; }}\n'
    )
    (tmp_path / "profile.py").write_text(
        "import os\n"
        "class PayloadProfile:\n"
        "    DEVICE_LEVEL = 24\n"
        "nonce = os.urandom(PayloadProfile.DEVICE_LEVEL)\n"
    )
    (tmp_path / "KeyFactory.java").write_text(
        "class KeyFactory {\n"
        "    Object key = KeyPairGenerator.getInstance(Defaults.DEVICE_LEVEL);\n"
        "}\n"
    )

    dsa_paths = {f.evidence_path for f in scan_path(tmp_path) if f.family == "DSA"}
    assert "profile.py" not in dsa_paths
    assert "KeyFactory.java" in dsa_paths
