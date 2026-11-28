"""Step 6: render findings to the terminal or to JSON."""

from __future__ import annotations

import difflib
import json
import re
import textwrap

from rich.console import Console
from rich.text import Text

from . import __version__
from .models import Finding, ScanResult, Severity
from .rules import RULES

WRAP = 76
INDENT = "    "
COLOURS = {Severity.HIGH: "bold red", Severity.MEDIUM: "bold dark_orange", Severity.LOW: "grey62"}
DETERMINISTIC = "Rule and location are deterministic."


def summary_line(result: ScanResult) -> str:
    counts = {s: 0 for s in Severity}
    for f in result.findings:
        counts[f.severity] += 1
    total = len(result.findings)
    noun = "finding" if total == 1 else "findings"
    files = "file" if result.files_scanned == 1 else "files"
    parts = [f"IaC Sentinel {__version__.rsplit('.', 1)[0]}",
             f"scanned {result.files_scanned} {files}"]
    if total:
        by_sev = ", ".join(f"{counts[s]} {s.label.lower()}"
                           for s in sorted(Severity, reverse=True) if counts[s])
        parts.append(f"{total} {noun} ({by_sev})")
    else:
        parts.append("no findings")
    if result.unevaluated:
        parts.append(f"{len(result.unevaluated)} could not evaluate")
    if result.errors:
        parts.append(f"{len(result.errors)} could not parse")
    return "  ·  ".join(parts)


def numbered(start: int, lines: list[str], marks: dict[int, str]) -> list[str]:
    width = len(str(start + len(lines) - 1))
    return [f"  {marks.get(start + i, ' ')} {start + i:>{width}} | {text}".rstrip()
            for i, text in enumerate(lines)]


def diff_lines(start: int, old: list[str], new: list[str]) -> list[tuple[str, str]]:
    """Changed lines only, as ("-"/"+", formatted line), numbered like the sample."""
    width = len(str(start + max(len(old), len(new)) - 1))
    out: list[tuple[str, str]] = []
    matcher = difflib.SequenceMatcher(a=old, b=new, autojunk=False)
    for tag, a0, a1, b0, b1 in matcher.get_opcodes():
        if tag == "equal":
            continue
        out += [("-", f"  - {start + i:>{width}} | {old[i]}".rstrip()) for i in range(a0, a1)]
        out += [("+", f"  + {start + i:>{width}} | {new[i]}".rstrip()) for i in range(b0, b1)]
    return out


def wrap(text: str) -> list[str]:
    return textwrap.wrap(re.sub(r"\s+", " ", text).strip(), width=WRAP,
                         initial_indent=INDENT, subsequent_indent=INDENT,
                         break_on_hyphens=False, break_long_words=False)


def provenance(finding: Finding) -> str:
    exp = finding.explanation
    if exp is not None and exp.source == "model":
        hidden = ""
        if finding.fix is not None and not finding.fix.shown:
            reason = "did not parse" if not finding.fix.parses else "did not clear the rule"
            hidden = f" Its suggested fix {reason}, so it is not shown."
        return f"Explained by {exp.model}, {exp.location}.{hidden} {DETERMINISTIC}"
    note = exp.note if exp is not None and exp.note else "No model used."
    return f"Stock rule description. {note} {DETERMINISTIC}"


def render_finding(console: Console, f: Finding) -> None:
    head = Text()
    head.append(f.severity.label, style=COLOURS[f.severity])
    head.append(f"  {f.rule_id}  ", style="bold")
    head.append(f.title, style="bold")
    console.print(head)
    console.print(f"  {f.file}:{f.line}", style="cyan")
    console.print()
    for line in numbered(f.excerpt_start, f.excerpt, {f.line: ">"}):
        console.print(Text(line))
    console.print()
    console.print("  Why it matters", style="bold")
    text = f.explanation.text if f.explanation else RULES[f.rule_id].description
    for line in wrap(text):
        console.print(Text(line))
    if f.fix is not None and f.fix.shown:
        console.print()
        console.print(Text("  Suggested fix  (parses: yes)", style="bold"))
        for sign, line in diff_lines(f.excerpt_start, f.excerpt, f.fix.lines):
            console.print(Text(line, style="red" if sign == "-" else "green"))
    console.print()
    console.print(Text(f"  {provenance(f)}", style="dim"))


def render_terminal(console: Console, result: ScanResult) -> None:
    console.print(Text(summary_line(result), style="bold"))
    for f in result.findings:
        console.print()
        render_finding(console, f)
    if result.unevaluated:
        console.print()
        console.print("Could not evaluate", style="bold")
        console.print(Text(f"{INDENT[:2]}v0 handles literal values only; these depend on "
                           "expressions it does not resolve."))
        for u in result.unevaluated:
            console.print(Text(f"  {u.rule_id}  {u.file}:{u.line}  {u.resource}  {u.expression}"))
    if result.errors:
        console.print()
        console.print("Could not parse", style="bold")
        for file, message in result.errors:
            console.print(Text(f"  {file}: {message}"))
    for warning in result.warnings:
        console.print()
        console.print(Text(f"Note: {warning}", style="dim"))


def to_json(result: ScanResult) -> str:
    def finding(f: Finding) -> dict:
        exp = f.explanation
        return {
            "rule_id": f.rule_id,
            "severity": f.severity.label,
            "title": f.title,
            "file": f.file,
            "line": f.line,
            "resource": f.resource,
            "excerpt": {"start_line": f.excerpt_start, "lines": f.excerpt},
            "explanation": None if exp is None else {
                "source": exp.source, "text": exp.text, "model": exp.model,
                "location": exp.location, "note": exp.note,
            },
            "fix": None if f.fix is None else {
                "lines": f.fix.lines, "parses": f.fix.parses,
                "clears_rule": f.fix.clears_rule, "shown": f.fix.shown,
            },
        }

    counts = {s.label.lower(): sum(1 for f in result.findings if f.severity == s)
              for s in sorted(Severity, reverse=True)}
    payload = {
        "tool": "iac-sentinel",
        "version": __version__,
        "files_scanned": result.files_scanned,
        "summary": counts,
        "findings": [finding(f) for f in result.findings],
        "could_not_evaluate": [vars(u) for u in result.unevaluated],
        "could_not_parse": [{"file": f, "message": m} for f, m in result.errors],
        "warnings": result.warnings,
    }
    return json.dumps(payload, indent=2)
