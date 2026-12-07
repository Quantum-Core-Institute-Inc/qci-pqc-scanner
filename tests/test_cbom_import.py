import json
from qci_pqc.cbom_import import import_cbom

def test_import_reads_crypto_components(tmp_path):
    cbom = {"components": [
        {"type": "cryptographic-asset", "name": "RSA", "bom-ref": "c1",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"name": "RSA"}}},
        {"type": "library", "name": "left-pad"},
    ]}
    p = tmp_path / "cbom.json"
    p.write_text(json.dumps(cbom))
    got = import_cbom(p)
    assert len(got) == 1
    assert got[0]["name"] == "RSA"
