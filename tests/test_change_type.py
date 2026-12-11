from qci_pqc.change_type import change_type

def test_config_is_config():
    assert change_type("nginx.conf") == "config"

def test_java_is_source():
    assert change_type("Cipher.java") == "source"

def test_jar_is_artifact():
    assert change_type("lib/app.jar") == "artifact"
