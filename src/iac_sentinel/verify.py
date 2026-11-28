"""Step 5: verify a suggested fix in memory. Nothing is written to disk.

The fix replaces the excerpt lines in a copy of the file; the copy is
re-parsed and the same rule is run again. A fix is shown only if the copy
parses and the finding is gone.
"""

from __future__ import annotations

from .models import Finding, Fix, Hit, Unresolved
from .parsing import ParsedFile, ParseError, TerraformFile, parse_text
from .rules import RULES, ScanContext


def kind_of(parsed: ParsedFile) -> str:
    return "terraform" if isinstance(parsed, TerraformFile) else "docker"


def same_resource(items: list[Hit | Unresolved], resource: str) -> list[Hit | Unresolved]:
    return [i for i in items if i.resource == resource]


def verify_fix(finding: Finding, parsed: ParsedFile, ctx: ScanContext,
               fixed_lines: list[str]) -> Fix:
    rule = RULES[finding.rule_id]
    start = finding.excerpt_start
    end = start + len(finding.excerpt) - 1
    lines = parsed.lines[:start - 1] + fixed_lines + parsed.lines[end:]
    try:
        patched = parse_text(parsed.path, kind_of(parsed), "\n".join(lines) + "\n")
    except ParseError:
        return Fix(fixed_lines, parses=False, clears_rule=False)

    patched_ctx = ScanContext([patched if f is parsed else f for f in ctx.terraform_files])
    before = same_resource([i for i in rule.check(parsed, ctx) if isinstance(i, Hit)],
                           finding.resource)
    # An expression the rule cannot evaluate does not count as cleared.
    after = same_resource(list(rule.check(patched, patched_ctx)), finding.resource)
    region = range(start, start + len(fixed_lines))
    cleared = len(after) < len(before) and not any(i.line in region for i in after)
    return Fix(fixed_lines, parses=True, clears_rule=cleared)
