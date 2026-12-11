"""Label a finding by how it changes. Config, source, or artifact."""
from pathlib import Path
CONFIG = {".conf", ".cnf", ".yml", ".yaml", ".json", ".properties", ".toml", ".ini"}
ARTIFACT = {".jar", ".class", ".whl", ".so", ".dll", ".exe"}


def change_type(path: str) -> str:
    """Config can change without a release. Source and artifact cannot."""
    suffix = Path(path).suffix.lower()
    if suffix in CONFIG:
        return "config"
    if suffix in ARTIFACT:
        return "artifact"
    return "source"
