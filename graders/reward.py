from __future__ import annotations

from dataclasses import dataclass

from graders.health import HealthReport
from graders.security import SecurityReport

# Step budgets per difficulty tier
STEP_BUDGETS: dict[str, int] = {
    "easy":   10,
    "medium": 20,
    "hard":   30,
}


def compute_efficiency_bonus(steps_taken: int, difficulty: str) -> float:
    """Return an efficiency multiplier bonus (0.0–0.15).

    Full bonus (0.15) if steps_taken == 0.
    Decays linearly to 0.0 at step_budget exhaustion.
    """
    step_budget = STEP_BUDGETS.get(difficulty, STEP_BUDGETS["medium"])
    efficiency_ratio = max(0.0, 1.0 - (steps_taken / step_budget))
    return round(0.15 * efficiency_ratio, 4)


@dataclass
class RewardBreakdown:
    security_score: float
    health_score: float
    efficiency_bonus: float
    total_reward: float

    @classmethod
    def from_reports(
        cls,
        security: SecurityReport,
        health: HealthReport,
        initial_leaks: int | None = None,
        steps_taken: int = 0,
        difficulty: str = "medium",
    ) -> "RewardBreakdown":
        if initial_leaks is None:
            initial_leaks = security.finding_count

        # --- Detection score (secrets found / total leaks touched) ---
        if initial_leaks <= 0:
            detection_score = 1.0
        else:
            fixed = max(initial_leaks - security.finding_count, 0)
            detection_score = round(fixed / initial_leaks, 4)

        # --- Remediation score (same as detection for now; can be split later) ---
        remediation_score = detection_score

        # --- Weighted base: 40% detection + 60% remediation ---
        base = round(0.4 * detection_score + 0.6 * remediation_score, 4)

        # --- Health gate ---
        health_score = round(health.score, 4)

        # --- Efficiency bonus (up to +0.15) ---
        efficiency_bonus = compute_efficiency_bonus(steps_taken, difficulty)

        # --- Total: base * health + efficiency (only when progress made) ---
        # Efficiency bonus only applies when the agent has actually fixed something.
        # Without this gate, an agent gets free reward just for existing.
        if base > 0:
            total_reward = round(min(0.999, base * health_score + efficiency_bonus), 4)
        else:
            total_reward = 0.001

        # Final clamp: validator requires strict (0, 1) — never exactly 0.0 or 1.0
        total_reward = max(0.001, min(0.999, total_reward))

        # Keep security_score field equal to detection_score for API compat
        return cls(
            security_score=detection_score,
            health_score=health_score,
            efficiency_bonus=efficiency_bonus,
            total_reward=total_reward,
        )
