"""Phase 1 acceptance: a scan of the sample repo prints correct findings."""

from pathlib import Path

from typer.testing import CliRunner

from iac_sentinel.cli import app
from iac_sentinel.scanner import scan

SAMPLE = Path(__file__).parent.parent / "examples" / "sample-infra"


def test_sample_findings():
    result, _, _ = scan(SAMPLE)
    got = {(f.rule_id, Path(f.file).name, f.line) for f in result.findings}
    assert ("S3-001", "storage.tf", 7) in got
    assert ("SG-001", "network.tf", 13) in got
    assert ("DK-001", "Dockerfile", 1) in got
    # Dockerfile.worker switches to a non-root user; HTTPS-only rule is not SSH/RDP.
    assert not any(f.rule_id == "DK-001" and f.file.endswith("Dockerfile.worker")
                   for f in result.findings)
    assert not any(f.rule_id == "SG-001" and f.line == 21 for f in result.findings)
    # RDP rule depends on a variable: reported as could-not-evaluate, not a finding.
    assert any(u.rule_id == "SG-001" and u.line == 29 for u in result.unevaluated)
    # Highest severity first.
    severities = [f.severity for f in result.findings]
    assert severities == sorted(severities, reverse=True)


def test_cli_no_explain_output():
    out = CliRunner().invoke(app, ["scan", str(SAMPLE), "--no-explain"])
    assert out.exit_code == 0, out.output
    first = out.output.splitlines()[0]
    assert first.startswith("IaC Sentinel 0.1  ·  scanned 4 files  ·  ")
    assert "  > 13 |     cidr_blocks = [\"0.0.0.0/0\"]" in out.output
    assert "Why it matters" in out.output
    assert "Rule and location are deterministic." in out.output
    assert "\x1b[" not in out.output  # plain text when not a terminal
