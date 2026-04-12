"""OpenEnv-compatible grader entry point.

This module provides the `grade` function expected by the OpenEnv framework.
It's referenced in openenv.yaml via the `grader` field on each task.
"""
from __future__ import annotations

from typing import Any


def grade(action: Any, observation: Any) -> float:
    """Grade a single step by extracting the reward from the observation.

    The OpenEnv framework calls this after each step. Our environment
    already computes a composite reward inside the /step endpoint,
    so we simply extract and return it.

    Returns:
        float: Reward value strictly in (0, 1).
    """
    if isinstance(observation, dict):
        # Try session.reward first (our standard format)
        session = observation.get("session")
        if isinstance(session, dict):
            return float(session.get("reward", 0.001))
        # Direct reward field
        reward = observation.get("reward")
        if reward is not None:
            return float(reward)
    return 0.001
