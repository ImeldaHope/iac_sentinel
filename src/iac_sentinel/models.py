"""Core data types shared by the pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name

    @classmethod
    def parse(cls, value: str) -> "Severity":
        return cls[value.strip().upper()]


@dataclass
class Hit:
    """What a rule function reports: where, and which resource."""

    line: int
    resource: str


@dataclass
class Unresolved:
    """A rule could not decide because the value is an expression, not a literal."""

    line: int
    resource: str
    expression: str


@dataclass
class Fix:
    lines: list[str]
    parses: bool
    clears_rule: bool

    @property
    def shown(self) -> bool:
        return self.parses and self.clears_rule


@dataclass
class Explanation:
    """Either a model explanation or the rule's stock description."""

    text: str
    source: str  # "model" or "stock"
    model: str | None = None
    location: str | None = None  # "local" or a host name
    note: str | None = None  # why the model's output was not used, if it was not


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    file: str  # display path
    line: int
    resource: str
    excerpt_start: int
    excerpt: list[str]
    explanation: Explanation | None = None
    fix: Fix | None = None
    path: str = ""  # absolute path, not shown


@dataclass
class Unevaluated:
    rule_id: str
    file: str
    line: int
    resource: str
    expression: str


@dataclass
class ScanResult:
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)
    unevaluated: list[Unevaluated] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)  # (file, message)
    warnings: list[str] = field(default_factory=list)
