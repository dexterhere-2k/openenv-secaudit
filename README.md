---
title: SecretsAuditEnv
sdk: docker
app_port: 7860
pinned: false
---

# SecretsAuditEnv

SecretsAuditEnv is a FastAPI benchmark for evaluating secret-remediation agents in isolated task workspaces.

## Space Layout

- `server/`: environment manager and HTTP API
- `graders/`: security, health, and reward scoring
- `tasks/`: 13 benchmark tasks
- `inference.py`: headless agent loop
- `tools/generate_tasks.py`: regenerates the task corpus
- `Dockerfile`: Hugging Face Spaces container build
- `hf_space_entrypoint.sh`: Space startup command

## Upload To Hugging Face Spaces

1. Create a new Space and choose the `Docker` SDK.
2. Upload this repository.
3. Add these Space secrets or variables:
   - `API_BASE_URL`
   - `HF_TOKEN`
   - `MODEL_NAME`
   - `ENV_URL` (optional; defaults to the local service URL)
   - `TASK_ID` (optional; defaults to `task_1`)
4. Start the Space. The container will regenerate the task fixtures and launch the API on port `7860`.

## Local Run

```bash
python3 -m pip install -r requirements.txt --break-system-packages
python3 tools/generate_tasks.py
uvicorn server.app:app --host 0.0.0.0 --port 7860
```

## API

- `GET /`
- `GET /health`
- `GET /tasks`
- `GET /state`
- `POST /reset`
- `POST /step`

## Notes

- Tasks 1 to 12 use directory-based secret scanning.
- Task 13 uses git-history scanning and requires `git-filter-repo`, which is installed in the Docker image.
- Keep `.env` local only. For Spaces, use repository Variables and Secrets instead.
