from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from server.environment import SecretsAuditEnvironment


app = FastAPI(title="SecretsAuditEnv", version="3.0")
environment = SecretsAuditEnvironment(repo_root=Path(__file__).resolve().parents[1])


class ResetRequest(BaseModel):
    task_id: int | str | None = None
    id: int | str | None = None


class StepRequest(BaseModel):
    action: str = Field(..., min_length=1)


def _parse_task_id(raw: Any) -> int:
    if raw is None:
        return 1
    if isinstance(raw, int):
        task_id = raw
    else:
        text = str(raw).strip()
        if text.startswith("task_"):
            text = text.split("_", 1)[1]
        try:
            task_id = int(text)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid task_id value.") from exc
    if not 1 <= task_id <= 13:
        raise HTTPException(status_code=422, detail="task_id must be between 1 and 13.")
    return task_id


@app.get("/")
def root() -> dict:
    return {
        "name": "SecretsAuditEnv",
        "version": "3.0",
        "status": "ok",
        "docs": "/docs",
        "tasks_endpoint": "/tasks",
    }


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/state")
def get_state() -> dict:
    return environment.state()


@app.get("/tasks")
def get_tasks() -> dict:
    return {"tasks": environment.list_tasks()}


@app.post("/reset")
def reset(
    request: ResetRequest | None = None,
    task_id: Annotated[str | int | None, Query()] = None,
) -> dict:
    try:
        raw_task_id: Any = task_id
        if raw_task_id is None and request is not None:
            raw_task_id = request.task_id if request.task_id is not None else request.id
        resolved_task_id = _parse_task_id(raw_task_id)
        return environment.reset(resolved_task_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/step")
def step(request: StepRequest) -> dict:
    try:
        return environment.step(request.action)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
