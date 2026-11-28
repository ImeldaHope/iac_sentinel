"""Phase 4: measure IaC Sentinel against Checkov on a deliberately vulnerable repo.

Run inside the measure image (see measure/README.md). Writes RESULTS.md,
results.json and explanations.md into --out.
"""

from __future__ import annotations

import argparse
import json
import platform
import subprocess
import time
from collections import defaultdict
from pathlib import Path

from iac_sentinel import __version__
from iac_sentinel.explain import OllamaClient, explain_findings
from iac_sentinel.parsing import TerraformFile
from iac_sentinel.rules import RULES
from iac_sentinel.scanner import scan

# Checkov checks used as the reference for each of the ten rule categories.
REFERENCE = {
    "S3-001": ["CKV_AWS_20", "CKV_AWS_57"],
    "S3-002": ["CKV_AWS_145"],
    "SG-001": ["CKV_AWS_24", "CKV_AWS_25"],
    "SG-002": ["CKV_AWS_260", "CKV_AWS_277"],
    "IAM-001": ["CKV_AWS_1", "CKV_AWS_62", "CKV_AWS_63"],
    "RDS-001": ["CKV_AWS_17"],
    "TF-001": ["CKV_SECRET_* inside a variable block"],
    "DK-001": ["CKV_DOCKER_3", "CKV_DOCKER_8"],
    "DK-002": ["CKV_DOCKER_7"],
    "DK-003": ["CKV_DOCKER_4", "CKV_SECRET_* on an ENV line"],
}
REFERENCE_NOTES = {
    "S3-002": "Checkov's CKV_AWS_19 (encrypted at rest) passes every bucket because AWS "
              "now encrypts by default; CKV_AWS_145 (encryption configured, KMS) is the "
              "closest check that still fails on a bucket with no encryption configuration.",
    "SG-002": "Checkov has no single \"any port\" check; port 80 and port -1 are the "
              "nearest equivalents.",
    "DK-003": "CKV_DOCKER_4 flags every ADD, not only remote ones.",
}


def check_to_rule() -> dict[str, str]:
    return {check: rule for rule, checks in REFERENCE.items() for check in checks
            if check.startswith("CKV_") and "*" not in check}


def normalise(path: str, repo: Path) -> str:
    path = path.lstrip("/")
    prefix = repo.name + "/"
    return path[len(prefix):] if path.startswith(prefix) else path


def variable_at(repo: Path, file: str, line: int) -> str | None:
    path = repo / file
    if path.suffix != ".tf":
        return None
    result, parsed, _ = scan(path)
    for pf in parsed.values():
        if isinstance(pf, TerraformFile):
            for block in pf.blocks("variable"):
                if block.start <= line <= block.end:
                    return block.label
    return None


def env_line(repo: Path, file: str, line: int) -> bool:
    path = repo / file
    if not path.name.startswith("Dockerfile"):
        return False
    lines = path.read_text().splitlines()
    return 0 < line <= len(lines) and lines[line - 1].strip().upper().startswith("ENV")


def reference_findings(checkov: list[dict], repo: Path) -> set[tuple[str, str, str]]:
    mapping = check_to_rule()
    found: set[tuple[str, str, str]] = set()
    for report in checkov:
        for item in report["results"].get("failed_checks", []):
            check, file = item["check_id"], normalise(item["file_path"], repo)
            start = (item.get("file_line_range") or [0])[0]
            if check in mapping:
                rule = mapping[check]
                resource = "" if rule.startswith("DK-") else item["resource"]
                found.add((rule, file, resource))
            elif check.startswith("CKV_SECRET_"):
                variable = variable_at(repo, file, start)
                if variable:
                    found.add(("TF-001", file, variable))
                elif env_line(repo, file, start):
                    found.add(("DK-003", file, ""))
    return found


def our_key(rule: str, file: str, resource: str) -> tuple[str, str, str]:
    if rule.startswith("DK-"):
        return rule, file, ""
    return rule, file, resource.removeprefix("data.")


def hardware() -> str:
    cpu = "unknown CPU"
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    cores = len([l for l in Path("/proc/cpuinfo").read_text().splitlines()
                 if l.startswith("processor")])
    return f"{cpu}, {cores} threads, CPU only (no GPU), {platform.machine()}, inside Docker"


def pct(n: int, d: int) -> str:
    return f"{n}/{d} ({100 * n / d:.0f}%)" if d else "0/0 (n/a)"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--checkov", type=Path, required=True)
    ap.add_argument("--checkov-version", default="unknown")
    ap.add_argument("--hand-check", type=Path, required=True)
    ap.add_argument("--extra", type=Path, nargs="*", default=[],
                    help="More paths to explain so the rating sheet reaches 30 entries.")
    ap.add_argument("--ollama-url", default="http://ollama:11434")
    ap.add_argument("--model", default="llama3.2:1b")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    repo = args.repo.resolve()
    commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
                            capture_output=True, text=True).stdout.strip() or "unknown"

    # Rules only.
    t0 = time.perf_counter()
    result, parsed, ctx = scan(repo)
    rules_seconds = time.perf_counter() - t0

    reference = reference_findings(json.loads(args.checkov.read_text()), repo)
    ours = {our_key(f.rule_id, normalise(f.file, repo), f.resource) for f in result.findings}
    hand = json.loads(args.hand_check.read_text())

    rows = []
    totals = defaultdict(int)
    for rule in RULES:
        ref = {r for r in reference if r[0] == rule}
        mine = {o for o in ours if o[0] == rule}
        matched = ref & mine
        real = sum(bool(hand.get("|".join(key), {}).get("real")) for key in mine)
        rows.append((rule, len(ref), len(matched), len(mine), real))
        for name, value in zip(("ref", "matched", "mine", "real"), rows[-1][1:]):
            totals[name] += value
    unchecked = [k for k in ours if "|".join(k) not in hand]

    # Explanations and fixes.
    client = OllamaClient(url=args.ollama_url, model=args.model)
    t0 = time.perf_counter()
    explain_findings(result, parsed, ctx, client, None)
    explain_seconds = time.perf_counter() - t0
    explained = list(result.findings)
    for extra in args.extra:
        extra_result, extra_parsed, extra_ctx = scan(extra)
        explain_findings(extra_result, extra_parsed, extra_ctx, client, None)
        explained += extra_result.findings
    rating_set = explained[:30]
    fixes = [f.fix for f in explained if f.fix is not None]
    model_explained = [f for f in explained if f.explanation and f.explanation.source == "model"]
    warnings = result.warnings

    n = len(result.findings)
    per_rules = rules_seconds / n if n else 0.0
    per_explained = explain_seconds / n if n else 0.0

    lines = [
        f"# Measurement: IaC Sentinel {__version__} on TerraGoat",
        "",
        f"- Repository: bridgecrewio/terragoat at `{commit}`",
        f"- Reference: Checkov {args.checkov_version}, failed checks mapped to the ten rule "
        "categories (table below)",
        f"- Model: `{args.model}` via Ollama",
        f"- Hardware: {hardware()}",
        f"- Files scanned: {result.files_scanned}; findings: {n}; could not evaluate: "
        f"{len(result.unevaluated)}",
        "",
        "## Recall and precision",
        "",
        "| Rule | Reference findings | Found by IaC Sentinel | IaC Sentinel findings | Real (hand check) |",
        "|---|---:|---:|---:|---:|",
    ]
    for rule, ref, matched, mine, real in rows:
        lines.append(f"| {rule} | {ref} | {matched} | {mine} | {real} |")
    lines += [
        f"| **Total** | **{totals['ref']}** | **{totals['matched']}** | **{totals['mine']}** "
        f"| **{totals['real']}** |",
        "",
        f"- **Recall**: {pct(totals['matched'], totals['ref'])} of reference findings in the ten categories",
        f"- **Precision**: {pct(totals['real'], totals['mine'])} of IaC Sentinel findings are real, checked by hand"
        + (f" ({len(unchecked)} not yet hand-checked)" if unchecked else ""),
        f"- Findings IaC Sentinel reported that the reference did not: "
        f"{', '.join(sorted('|'.join(k) for k in ours - reference)) or 'none'}",
        f"- Reference findings IaC Sentinel missed: "
        f"{', '.join(sorted('|'.join(k) for k in reference - ours)) or 'none'}",
        "",
        "Units are (rule, file, resource): two Checkov checks on the same resource in the "
        "same category count once, as do two open ingress blocks in one security group.",
        "",
        "## Fixes and explanations",
        "",
        f"Over {len(explained)} explained findings (TerraGoat plus "
        f"{', '.join(str(e) for e in args.extra) or 'nothing else'}):",
        "",
        f"- Explanations that passed the checks: {pct(len(model_explained), len(explained))}",
        f"- Fixes that parse: {pct(sum(f.parses for f in fixes), len(fixes))} of suggested fixes",
        f"- Fixes that clear the rule: {pct(sum(f.clears_rule for f in fixes), len(fixes))} of suggested fixes",
        f"- Fixes shown to the user: {pct(sum(f.shown for f in fixes), len(explained))} of findings",
        "- Explanations rated useful: not yet rated. Rate the "
        f"{len(rating_set)} entries in `explanations.md` from 1 to 3.",
        "",
        "## Time per finding (TerraGoat)",
        "",
        f"- Without explanations (`--no-explain`): {per_rules * 1000:.1f} ms",
        f"- With explanations: {per_explained:.1f} s",
        "",
        "## Reference mapping",
        "",
        "| Rule | Checkov checks | Note |",
        "|---|---|---|",
    ]
    for rule, checks in REFERENCE.items():
        lines.append(f"| {rule} | {', '.join(checks)} | {REFERENCE_NOTES.get(rule, '')} |")
    if warnings:
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in warnings]
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "RESULTS.md").write_text("\n".join(lines) + "\n")

    sheet = [
        f"# Explanation rating sheet ({args.model})",
        "",
        "Rate each explanation 1 (not useful), 2 (somewhat), 3 (useful). A second "
        "engineer's rating goes in the second column.",
        "",
    ]
    for i, f in enumerate(rating_set, 1):
        exp = f.explanation
        sheet += [
            f"## {i}. {f.rule_id} {f.file}:{f.line} ({f.resource})",
            "",
            "```",
            *[f"{f.excerpt_start + j:>4} | {line}" for j, line in enumerate(f.excerpt)],
            "```",
            "",
            f"**Source:** {exp.source}" + (f" ({exp.note})" if exp.note else ""),
            "",
            f"> {exp.text}",
            "",
            "Fix: " + ("none suggested" if f.fix is None else
                       f"parses={f.fix.parses}, clears rule={f.fix.clears_rule}"),
            "",
            "Rating (you): _  ·  Rating (second engineer): _",
            "",
        ]
    (args.out / "explanations.md").write_text("\n".join(sheet))

    (args.out / "results.json").write_text(json.dumps({
        "commit": commit, "checkov_version": args.checkov_version, "model": args.model,
        "hardware": hardware(), "rows": rows, "totals": totals,
        "rules_seconds": rules_seconds, "explain_seconds": explain_seconds,
        "fixes": [{"parses": f.parses, "clears_rule": f.clears_rule, "lines": f.lines}
                  for f in fixes],
        "warnings": warnings,
    }, indent=2))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
