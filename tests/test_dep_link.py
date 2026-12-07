from qci_pqc.dep_link import link_finding

def test_finding_links_to_nearest_manifest():
    manifests = {
        "pyproject.toml": ["cryptography"],
        "services/api/package.json": ["node-forge"],
    }
    assert link_finding("services/api/src/tls.js", manifests) == "node-forge"
    assert link_finding("src/keys.py", manifests) == "cryptography"
