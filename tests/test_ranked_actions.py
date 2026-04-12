"""Tests for ranked action suggestion logic."""
from __future__ import annotations

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from server.observation import compute_ranked_actions, estimate_file_suspicion, get_top_blocker


# ---------------------------------------------------------------------------
# estimate_file_suspicion
# ---------------------------------------------------------------------------

class TestFileSuspicion:
    def test_high_risk_keyword_raises_score(self):
        assert estimate_file_suspicion(".env") > 0.3
        assert estimate_file_suspicion("config.py") > 0.3
        assert estimate_file_suspicion("deploy.sh") > 0.3

    def test_generic_file_low_score(self):
        assert estimate_file_suspicion("readme.txt") == 0.3

    def test_score_capped_at_095(self):
        # A path with many keywords should still cap
        assert estimate_file_suspicion("secret_config_deploy_auth_token.py") <= 0.95


# ---------------------------------------------------------------------------
# compute_ranked_actions
# ---------------------------------------------------------------------------

VISIBLE_SECRETS = [
    {"id": "s1", "type": "aws_key",   "path": "config.py", "line": 3},
    {"id": "s2", "type": "db_passwd", "path": ".env",      "line": 1},
]

KNOWN_FILES = ["config.py", ".env", "auth.py"]


class TestRankedActions:
    def test_returns_list(self):
        result = compute_ranked_actions(
            inspected_files=set(),
            deep_inspected=set(),
            fixed_secrets=set(),
            visible_secrets=VISIBLE_SECRETS,
            known_files=KNOWN_FILES,
            difficulty="easy",
            hidden_count=1,
        )
        assert isinstance(result, list)

    def test_max_five_results(self):
        result = compute_ranked_actions(
            inspected_files=set(),
            deep_inspected=set(),
            fixed_secrets=set(),
            visible_secrets=VISIBLE_SECRETS,
            known_files=KNOWN_FILES,
            difficulty="medium",
            hidden_count=5,
        )
        assert len(result) <= 5

    def test_priority_descending(self):
        result = compute_ranked_actions(
            inspected_files=set(),
            deep_inspected=set(),
            fixed_secrets=set(),
            visible_secrets=VISIBLE_SECRETS,
            known_files=KNOWN_FILES,
            difficulty="hard",
            hidden_count=3,
        )
        priorities = [r["priority"] for r in result]
        assert priorities == sorted(priorities, reverse=True)

    def test_unfixed_secrets_ranked_high(self):
        result = compute_ranked_actions(
            inspected_files=set(),
            deep_inspected=set(),
            fixed_secrets=set(),
            visible_secrets=VISIBLE_SECRETS,
            known_files=KNOWN_FILES,
            difficulty="easy",
            hidden_count=0,
        )
        # Unfixed visible secrets should be at the top
        assert result[0]["action"] == "redact_secret"

    def test_all_fixed_suggests_gitleaks(self):
        result = compute_ranked_actions(
            inspected_files=set(),
            deep_inspected=set(),
            fixed_secrets={"s1", "s2"},
            visible_secrets=VISIBLE_SECRETS,
            known_files=KNOWN_FILES,
            difficulty="easy",
            hidden_count=0,
        )
        actions = [r["action"] for r in result]
        assert "run_gitleaks" in actions

    def test_git_history_suggested_for_hard(self):
        result = compute_ranked_actions(
            inspected_files=set(),
            deep_inspected=set(),
            fixed_secrets=set(),
            visible_secrets=VISIBLE_SECRETS,
            known_files=KNOWN_FILES,
            difficulty="hard",
            hidden_count=3,
        )
        actions = [r["action"] for r in result]
        assert "inspect_git_history" in actions


# ---------------------------------------------------------------------------
# get_top_blocker
# ---------------------------------------------------------------------------

class TestTopBlocker:
    def test_blocker_for_unfixed_secret(self):
        msg = get_top_blocker(VISIBLE_SECRETS, fixed_secrets=set(), hidden_count=0, difficulty="easy")
        assert "config.py" in msg or "aws_key" in msg

    def test_blocker_for_hidden_secrets(self):
        msg = get_top_blocker(VISIBLE_SECRETS, fixed_secrets={"s1", "s2"}, hidden_count=3, difficulty="hard")
        assert "hidden" in msg.lower() or "inspect" in msg.lower()

    def test_all_done_message(self):
        msg = get_top_blocker(VISIBLE_SECRETS, fixed_secrets={"s1", "s2"}, hidden_count=0, difficulty="easy")
        assert "submit" in msg.lower() or "addressed" in msg.lower()
