"""Step 1: find the files to scan."""

from __future__ import annotations

import os
from pathlib import Path

SKIP_DIRS = {".git", ".terraform", "node_modules", ".venv", "venv", "__pycache__"}


def kind_of(path: Path) -> str | None:
    if path.suffix == ".tf":
        return "terraform"
    if path.name.startswith("Dockerfile"):
        return "docker"
    return None


def discover(root: Path) -> list[tuple[Path, str]]:
    """Return (path, kind) for every *.tf and Dockerfile* under root, sorted."""
    if root.is_file():
        kind = kind_of(root)
        return [(root, kind)] if kind else []
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in filenames:
            path = Path(dirpath) / name
            kind = kind_of(path)
            if kind:
                found.append((path, kind))
    return sorted(found)
