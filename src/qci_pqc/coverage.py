"""Record evidence from the current scan without mixing worker threads."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from threading import local


@dataclass
class _Coverage:
    files: int = 0
    skipped: list[str] = field(default_factory=list)
    parsers: set[str] = field(default_factory=set)
    inspected: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    exclusions: set[tuple[str, str, str]] = field(default_factory=set)


_worker = local()


def reset() -> None:
    _worker.coverage = _Coverage()


def _current() -> _Coverage:
    if not hasattr(_worker, "coverage"):
        reset()
    return _worker.coverage


def saw_file() -> None:
    _current().files += 1


def inspected(layer: str, path: str) -> None:
    _current().inspected[layer].add(path)


def excluded(layer: str, path: str, reason: str) -> None:
    _current().exclusions.add((layer, path, reason))


def skip(path: str, reason: str, *, layer: str = "scan_inputs") -> None:
    _current().skipped.append(f"{path}: {reason}")
    excluded(layer, path, reason)


def used(parser: str) -> None:
    _current().parsers.add(parser)


def summary() -> dict:
    coverage = _current()
    return {
        "files_read": coverage.files,
        "parsers": sorted(coverage.parsers),
        "skipped": list(dict.fromkeys(coverage.skipped)),
        "partial": bool(coverage.skipped),
        "inspected_inputs": {layer: len(paths) for layer, paths in sorted(coverage.inspected.items())},
        "exclusions": [
            {"layer": layer, "path": path, "reason": reason}
            for layer, path, reason in sorted(coverage.exclusions)
        ],
    }


def is_binary(path: Path) -> bool:
    """A file with a null byte in the first 8 KB is not source."""
    try:
        with path.open("rb") as f:
            return b"\x00" in f.read(8192)
    except Exception:
        return False
