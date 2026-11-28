"""Terraform parsing with python-hcl2, keeping block line numbers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

import hcl2

START = "__start_line__"
END = "__end_line__"


@dataclass
class Block:
    kind: str  # "resource", "data", "variable"
    type: str  # e.g. aws_s3_bucket ("" for variables)
    name: str
    body: dict[str, Any]

    @property
    def start(self) -> int:
        return self.body.get(START, 1)

    @property
    def end(self) -> int:
        return self.body.get(END, self.start)

    @property
    def label(self) -> str:
        if self.kind == "variable":
            return f"var.{self.name}"
        prefix = "data." if self.kind == "data" else ""
        return f"{prefix}{self.type}.{self.name}"


@dataclass
class TerraformFile:
    path: Path
    text: str
    data: dict[str, Any]
    lines: list[str] = field(init=False)

    def __post_init__(self) -> None:
        self.lines = self.text.splitlines()

    def blocks(self, kind: str) -> Iterator[Block]:
        for entry in self.data.get(kind, []):
            if kind == "variable":
                for name, body in entry.items():
                    yield Block(kind, "", name, body)
                continue
            for rtype, named in entry.items():
                for name, body in named.items():
                    yield Block(kind, rtype, name, body)

    def resources(self, *types: str) -> Iterator[Block]:
        for block in self.blocks("resource"):
            if not types or block.type in types:
                yield block

    def find_line(self, start: int, end: int, pattern: str, default: int | None = None) -> int:
        """First line in [start, end] matching the regex, else default (or start)."""
        regex = re.compile(pattern)
        for number in range(start, min(end, len(self.lines)) + 1):
            if regex.search(self.lines[number - 1]):
                return number
        return start if default is None else default

    def attr_line(self, start: int, end: int, name: str) -> int:
        return self.find_line(start, end, rf"^\s*{re.escape(name)}\s*=")


def parse_terraform(path: Path, text: str) -> TerraformFile:
    return TerraformFile(path, text, hcl2.loads(text, with_meta=True))


def is_expression(value: Any) -> bool:
    """python-hcl2 renders anything that is not a literal as a "${...}" string."""
    return isinstance(value, str) and "${" in value


def nested_blocks(body: dict[str, Any], name: str) -> list[dict[str, Any]]:
    value = body.get(name)
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []
