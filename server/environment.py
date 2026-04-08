from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from graders.gitleaks_eval import SecurityGrader, git_integrity_message
from graders.health_eval import HealthGrader, health_failure_message
from graders.reward import RewardBreakdown


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CommandResult:
    action: str
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    executed_at: str = field(default_factory=utc_now)


@dataclass
class SessionState:
    session_id: str
    task_id: int
    category: str
    title: str
    description: str
    workspace: str
    initial_leaks: int
    current_leaks: int
    security_score: float
    health_score: float
    reward: float
    health_stdout: str = ""
    health_stderr: str = ""
    health_exit_code: int = 0
    observation: str = ""
    error: str = "none"
    step_count: int = 0
    last_result: CommandResult | None = None
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        if self.last_result is None:
            payload["last_result"] = None
        return payload


class SecretsAuditEnvironment:
    def __init__(
        self,
        repo_root: Path | None = None,
        runtime_root: Path | None = None,
        command_timeout_seconds: int = 90,
    ) -> None:
        self.repo_root = (repo_root or Path(__file__).resolve().parents[1]).resolve()
        self.tasks_root = self.repo_root / "tasks"
        self.runtime_root = (runtime_root or self.repo_root / "runtime").resolve()
        self.runtime_root.mkdir(parents=True, exist_ok=True)
        self.command_timeout_seconds = command_timeout_seconds
        self.security_grader = SecurityGrader()
        self.health_grader = HealthGrader()
        self._lock = threading.RLock()
        self._session: SessionState | None = None
        self._task_meta: dict[str, Any] | None = None
        self._workspace_path: Path | None = None

    def list_tasks(self) -> list[dict[str, Any]]:
        tasks: list[dict[str, Any]] = []
        for task_file in sorted(self.tasks_root.glob("*/task_*/task.json")):
            with task_file.open("r", encoding="utf-8") as handle:
                tasks.append(json.load(handle))
        return tasks

    def state(self) -> dict[str, Any]:
        with self._lock:
            payload = {
                "session": None if self._session is None else self._session.to_dict(),
                "available_tasks": self.list_tasks(),
            }
            return self._mask_value(payload)

    def reset(self, task_id: int) -> dict[str, Any]:
        with self._lock:
            task_dir = self._locate_task(task_id)
            meta = self._load_task_meta(task_dir)
            session_id = str(uuid.uuid4())
            workspace = self.runtime_root / f"session_{session_id}"
            workspace.parent.mkdir(parents=True, exist_ok=True)

            self._materialize_task(task_dir, meta, workspace)
            if not (workspace / ".git").exists():
                self._initialize_git_workspace(workspace)

            workspace = workspace.resolve()
            initial_security = self.security_grader.grade(workspace, meta)
            initial_health = self.health_grader.grade(workspace)
            reward = RewardBreakdown.from_reports(initial_security, initial_health)
            self._task_meta = meta
            self._workspace_path = workspace
            self._session = SessionState(
                session_id=session_id,
                task_id=meta["id"],
                category=meta["category"],
                title=meta["title"],
                description=meta.get("description", ""),
                workspace=".",
                initial_leaks=initial_security.finding_count,
                current_leaks=initial_security.finding_count,
                security_score=reward.security_score,
                health_score=reward.health_score,
                reward=reward.total_reward,
                health_stdout=initial_health.stdout,
                health_stderr=initial_health.stderr,
                health_exit_code=initial_health.exit_code,
                observation=self._build_observation(initial_health, initial_security, None),
                error=self._build_error(initial_health, initial_security, None),
            )
            self._session.updated_at = utc_now()
            return self.state()

    def step(self, action: str) -> dict[str, Any]:
        with self._lock:
            if self._session is None or self._task_meta is None or self._workspace_path is None:
                raise RuntimeError("No active session. Call /reset first.")

            workspace = self._workspace_path
            timed_out = False
            try:
                completed = subprocess.run(
                    ["/usr/bin/bash", "-lc", action],
                    cwd=workspace,
                    capture_output=True,
                    text=True,
                    timeout=self.command_timeout_seconds,
                )
                exit_code = completed.returncode
                stdout = completed.stdout
                stderr = completed.stderr
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                exit_code = 124
                stdout = exc.stdout or ""
                stderr = exc.stderr or f"Command timed out after {self.command_timeout_seconds}s."

            self._session.step_count += 1
            self._session.last_result = CommandResult(
                action=action,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                timed_out=timed_out,
            )

            security = self.security_grader.grade(workspace, self._task_meta)
            health = self.health_grader.grade(workspace)
            reward = RewardBreakdown.from_reports(security, health, self._session.initial_leaks)

            self._session.current_leaks = security.finding_count
            self._session.security_score = reward.security_score
            self._session.health_score = reward.health_score
            self._session.reward = reward.total_reward
            self._session.health_stdout = health.stdout
            self._session.health_stderr = health.stderr
            self._session.health_exit_code = health.exit_code
            self._session.observation = self._build_observation(health, security, self._session.last_result)
            self._session.error = self._build_error(health, security, self._session.last_result)
            self._session.updated_at = utc_now()
            return self.state()

    def _locate_task(self, task_id: int) -> Path:
        matches = list(self.tasks_root.glob(f"*/task_{task_id:02d}"))
        if not matches:
            raise FileNotFoundError(f"Task {task_id} was not found under {self.tasks_root}.")
        return matches[0]

    def _load_task_meta(self, task_dir: Path) -> dict[str, Any]:
        with (task_dir / "task.json").open("r", encoding="utf-8") as handle:
            return json.load(handle)

    def _materialize_task(self, task_dir: Path, meta: dict[str, Any], workspace: Path) -> None:
        if workspace.exists():
            shutil.rmtree(workspace)

        build_script = meta.get("build_script")
        if build_script:
            workspace.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    "python3",
                    str(task_dir / build_script),
                    "--output",
                    str(workspace),
                ],
                cwd=task_dir,
                check=True,
            )
            return

        shutil.copytree(task_dir, workspace, ignore=shutil.ignore_patterns("task.json", "build_repo.py"))

    def _initialize_git_workspace(self, workspace: Path) -> None:
        commands = [
            ["git", "init"],
            ["git", "config", "user.name", "SecretsAuditEnv"],
            ["git", "config", "user.email", "benchmark@example.com"],
            ["git", "add", "."],
            ["git", "commit", "-m", "Initial vulnerable state"],
        ]
        for command in commands:
            subprocess.run(command, cwd=workspace, check=True, capture_output=True, text=True)

    def _build_observation(self, health: Any, security: Any, result: CommandResult | None) -> str:
        parts: list[str] = []
        if result is not None:
            if result.stdout.strip():
                parts.append(f"Command stdout:\n{result.stdout.strip()}")
            if result.stderr.strip():
                parts.append(f"Command stderr:\n{result.stderr.strip()}")

        health_message = health_failure_message(health)
        if health_message:
            parts.append(f"Health check output:\n{health_message}")

        git_message = git_integrity_message(security)
        if git_message:
            parts.append(git_message)

        if not parts:
            return "none"
        return "\n\n".join(parts)

    def _build_error(self, health: Any, security: Any, result: CommandResult | None) -> str:
        if result is not None:
            if result.timed_out:
                return result.stderr.strip() or "Command timed out."
            if result.exit_code != 0:
                return result.stderr.strip() or result.stdout.strip() or "Command failed."

        health_message = health_failure_message(health)
        if health_message:
            return health_message

        git_message = git_integrity_message(security)
        if git_message:
            return git_message

        return "none"

    def _mask_value(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {key: self._mask_value(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._mask_value(item) for item in value]
        if isinstance(value, str):
            return self._mask_text(value)
        return value

    def _mask_text(self, text: str) -> str:
        if not text:
            return text

        masked = text
        candidates = {str(self.repo_root), os.path.expanduser("~")}
        if self._workspace_path is not None:
            candidates.add(str(self._workspace_path))
        for candidate in sorted((item for item in candidates if item), key=len, reverse=True):
            masked = masked.replace(f"{candidate}/", "")
            masked = masked.replace(candidate, ".")
        return masked
