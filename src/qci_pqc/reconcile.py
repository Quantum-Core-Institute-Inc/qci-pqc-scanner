"""Compare what the scanner found with what an imported CBOM declares."""


def reconcile(scanned: set[str], imported: set[str]) -> dict:
    """Both, only in the scan, only in the import."""
    return {
        "both": sorted(scanned & imported),
        "scan_only": sorted(scanned - imported),
        "import_only": sorted(imported - scanned),
    }
