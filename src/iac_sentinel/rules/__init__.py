"""Step 3: rules. Each rule is a function from a parsed file to hits.

A rule yields Hit (a finding) or Unresolved (the value it needed was an
expression; v0 evaluates literal values only). The model is never involved.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable

from ..models import Hit, Severity, Unresolved
from ..parsing import ParsedFile, TerraformFile


@dataclass
class ScanContext:
    """Everything a rule may look at beyond its own file (e.g. S3-002's
    separate encryption resources)."""

    terraform_files: list[TerraformFile] = field(default_factory=list)


RuleFunc = Callable[[ParsedFile, ScanContext], Iterable[Hit | Unresolved]]


@dataclass
class Rule:
    id: str
    severity: Severity
    title: str
    description: str
    kind: str  # "terraform" or "docker"
    check: RuleFunc


RULES: dict[str, Rule] = {}


def rule(id: str, severity: Severity, title: str, kind: str, description: str):
    def register(func: RuleFunc) -> RuleFunc:
        RULES[id] = Rule(id, severity, title, " ".join(description.split()), kind, func)
        return func

    return register


def rules_for(kind: str) -> list[Rule]:
    return [r for r in RULES.values() if r.kind == kind]


from . import docker, terraform  # noqa: E402,F401  (registers the rules)
