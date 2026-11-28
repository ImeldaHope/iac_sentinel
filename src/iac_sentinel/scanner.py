"""The pipeline: discover, parse, run rules, then hand findings on to explain."""

from __future__ import annotations

import os
from pathlib import Path

from .discovery import discover
from .models import Finding, Hit, ScanResult, Unevaluated, Unresolved
from .parsing import ParsedFile, ParseError, TerraformFile, parse_file
from .rules import Rule, ScanContext, rules_for

CONTEXT_LINES = 1


def display_path(path: Path) -> str:
    try:
        return os.path.relpath(path, Path.cwd()) if path.is_absolute() else str(path)
    except ValueError:
        return str(path)


def excerpt(lines: list[str], line: int) -> tuple[int, list[str]]:
    start = max(1, line - CONTEXT_LINES)
    end = min(len(lines), line + CONTEXT_LINES)
    return start, lines[start - 1:end]


def run_rule(rule: Rule, parsed: ParsedFile, ctx: ScanContext) -> list[Hit | Unresolved]:
    return list(rule.check(parsed, ctx))


def scan(root: Path) -> tuple[ScanResult, dict[str, ParsedFile], ScanContext]:
    files = discover(root)
    result = ScanResult(files_scanned=len(files))
    parsed: dict[str, ParsedFile] = {}
    for path, kind in files:
        try:
            parsed[str(path)] = parse_file(path, kind)
        except ParseError as exc:
            result.errors.append((display_path(path), str(exc)))
    ctx = ScanContext([p for p in parsed.values() if isinstance(p, TerraformFile)])

    for key, pf in parsed.items():
        kind = "terraform" if isinstance(pf, TerraformFile) else "docker"
        shown = display_path(pf.path)
        for rule in rules_for(kind):
            for item in run_rule(rule, pf, ctx):
                if isinstance(item, Unresolved):
                    result.unevaluated.append(
                        Unevaluated(rule.id, shown, item.line, item.resource, item.expression))
                    continue
                start, lines = excerpt(pf.lines, item.line)
                result.findings.append(Finding(
                    rule.id, rule.severity, rule.title, shown, item.line, item.resource,
                    start, lines, path=key,
                ))
    result.findings.sort(key=lambda f: (-f.severity, f.file, f.line, f.rule_id))
    result.unevaluated.sort(key=lambda u: (u.file, u.line, u.rule_id))
    return result, parsed, ctx
