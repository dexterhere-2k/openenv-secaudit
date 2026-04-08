from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from server.environment import SecretsAuditEnvironment


app = FastAPI(title="SecretsAuditEnv", version="3.0")
environment = SecretsAuditEnvironment(repo_root=Path(__file__).resolve().parents[1])


class ResetRequest(BaseModel):
    task_id: int = Field(..., ge=1, le=13)


class StepRequest(BaseModel):
    action: str = Field(..., min_length=1)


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
def reset(request: ResetRequest) -> dict:
    try:
        return environment.reset(request.task_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/step")
def step(request: StepRequest) -> dict:
    try:
        return environment.step(request.action)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
