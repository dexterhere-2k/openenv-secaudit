from __future__ import annotations

"""Spec-aligned wrapper for the health grader.

`HealthGrader` captures both `stdout` and `stderr` from pytest so agents can
see actionable runtime failures such as missing imports.
"""

from graders.health import HealthGrader as BaseHealthGrader, HealthReport


class HealthGrader(BaseHealthGrader):
    """Spec-facing health grader."""


def health_failure_message(report: HealthReport) -> str | None:
    if report.exit_code == 0 and report.score > 0:
        return None
    stderr = (report.stderr or "").strip()
    if stderr:
        return stderr
    stdout = (report.stdout or "").strip()
    if stdout:
        return stdout
    return "Health check failed with no captured output."

__all__ = ["HealthGrader", "HealthReport", "health_failure_message"]
