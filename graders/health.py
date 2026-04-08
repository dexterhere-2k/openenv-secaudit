from __future__ import annotations

import os
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path


@dataclass
class HealthReport:
    score: float
    passed: int
    failures: int
    errors: int
    total: int
    exit_code: int
    stdout: str
    stderr: str


class HealthGrader:
    def __init__(self, timeout_seconds: int = 60) -> None:
        self.timeout_seconds = timeout_seconds

    def grade(self, workspace: Path) -> HealthReport:
        workspace = workspace.resolve()
        report_path = workspace / ".secretsaudit_pytest.xml"
        if report_path.exists():
            report_path.unlink()

        command = (
            "if [ -f .env ]; then "
            "set -a && source .env && set +a; "
            "fi; "
            "pytest -q --junitxml .secretsaudit_pytest.xml"
        )
        env = os.environ.copy()
        existing_pythonpath = env.get("PYTHONPATH")
        env["PYTHONPATH"] = (
            f"{workspace}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else str(workspace)
        )
        try:
            completed = subprocess.run(
                ["/usr/bin/bash", "-lc", command],
                cwd=workspace,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=env,
            )
            exit_code = completed.returncode
            stdout = completed.stdout
            stderr = completed.stderr
        except subprocess.TimeoutExpired as exc:
            return HealthReport(
                score=0.0,
                passed=0,
                failures=0,
                errors=1,
                total=0,
                exit_code=124,
                stdout=exc.stdout or "",
                stderr=exc.stderr or f"pytest timed out after {self.timeout_seconds}s.",
            )

        passed, failures, errors, total = self._parse_junit_report(report_path)
        if errors > 0 or total == 0:
            score = 0.0
        else:
            score = round(passed / total, 4)

        return HealthReport(
            score=score,
            passed=passed,
            failures=failures,
            errors=errors,
            total=total,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
        )

    def _parse_junit_report(self, report_path: Path) -> tuple[int, int, int, int]:
        if not report_path.exists():
            return 0, 0, 1, 0

        root = ET.fromstring(report_path.read_text(encoding="utf-8"))
        if root.tag == "testsuites":
            testcases = root.findall(".//testcase")
        else:
            testcases = root.findall(".//testcase")

        total = len(testcases)
        failures = 0
        errors = 0
        for testcase in testcases:
            failures += len(testcase.findall("failure"))
            errors += len(testcase.findall("error"))
        passed = max(total - failures - errors, 0)
        return passed, failures, errors, total
