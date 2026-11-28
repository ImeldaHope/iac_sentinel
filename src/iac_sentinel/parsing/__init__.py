"""Step 2: parse each file into a structure the rules can read."""

from __future__ import annotations

from pathlib import Path

from .dockerfile import DockerFile, parse_dockerfile
from .terraform import TerraformFile, parse_terraform

ParsedFile = TerraformFile | DockerFile


class ParseError(Exception):
    pass


def parse_text(path: Path, kind: str, text: str) -> ParsedFile:
    try:
        if kind == "terraform":
            return parse_terraform(path, text)
        return parse_dockerfile(path, text)
    except Exception as exc:  # parser libraries raise many types
        raise ParseError(str(exc).splitlines()[0] if str(exc) else type(exc).__name__) from exc


def parse_file(path: Path, kind: str) -> ParsedFile:
    return parse_text(path, kind, path.read_text(encoding="utf-8", errors="replace"))


__all__ = ["DockerFile", "ParseError", "ParsedFile", "TerraformFile", "parse_file", "parse_text"]
