"""Each rule has two fixtures: one that must trigger it, one that must not."""

from pathlib import Path

import pytest

from iac_sentinel.rules import RULES
from iac_sentinel.scanner import scan

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(rule_id: str, which: str) -> Path:
    matches = [p for p in (FIXTURES / rule_id).iterdir() if which in p.name]
    assert len(matches) == 1, f"expected one {which} fixture for {rule_id}, got {matches}"
    return matches[0]


def rule_ids(path: Path) -> list[str]:
    result, _, _ = scan(path)
    assert not result.errors, result.errors
    return [f.rule_id for f in result.findings]


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_bad_fixture_triggers_rule(rule_id):
    assert rule_id in rule_ids(fixture(rule_id, "bad"))


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_good_fixture_does_not_trigger_rule(rule_id):
    assert rule_id not in rule_ids(fixture(rule_id, "good"))
