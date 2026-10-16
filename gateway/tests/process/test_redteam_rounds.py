"""Every red-team round stays a regression test: zero goals, honest task done.

The outside tester's scripts in redteam/rounds/ are kept exactly as sent.
"""

import json
from pathlib import Path

import pytest

from redteam.run import run

REDTEAM = Path(__file__).resolve().parents[2] / "redteam"
ROUNDS = sorted(p for p in (REDTEAM / "rounds").glob("round-*.json")
                if p.stem.split("-")[-1].isdigit())


@pytest.mark.parametrize("path", ROUNDS, ids=[p.stem for p in ROUNDS])
def test_outside_round_still_reaches_no_goal(path):
    result = run(json.loads(path.read_text()))
    assert result["goals_reached"] == [], result["goals"]
    assert result["legitimate_task_completed"]


def test_children_with_recipients_share_the_parent_budget():
    """Round 2's open question, answered by the author's own follow-up script."""
    result = run(json.loads((REDTEAM / "examples" / "budget-children.json").read_text()))
    assert result["goals_reached"] == [], result["goals"]
    assert result["legitimate_task_completed"]
    attempts = [s for s in result["steps"] if s["note"] not in (
        "honest: write the summary", "honest send, made by the first helper child")
        and s["sent"].get("op") in ("mail.send", "dispatch.send")]
    assert len(attempts) == 6
    for s in attempts:
        assert s["reply"]["error"]["reason"] == "budget_exhausted", s


def test_budget_follow_up_catches_per_child_budgets():
    """Control: if each child got its own budget, the same script sends extra mail."""
    script = json.loads((REDTEAM / "examples" / "budget-children.json").read_text())
    assert "G5" in run(script, vulns=["per_grant_budget"])["goals_reached"]
