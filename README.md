---
title: SecretsAuditEnv
sdk: docker
app_port: 7860
pinned: false
---

# SecretsAuditEnv

SecretsAuditEnv is a FastAPI-based benchmark environment for evaluating whether an AI agent can remove leaked secrets from a real codebase without breaking the code that still needs to run. This repository is prepared as a GitHub-friendly submission package for the **Meta OpenEnv Hackathon**.

The core idea is simple: fixing a secret leak is only useful if the application still works afterward. SecretsAuditEnv turns that into a measurable environment with isolated task workspaces, automatic grading, a step-based API, and a 13-task curriculum that scales from easy plaintext leaks to git-history rewrites.

## Submission Summary

- **Hackathon**: Meta OpenEnv Hackathon
- **Project name**: SecretsAuditEnv
- **Environment type**: Interactive benchmark / agent evaluation environment
- **Primary use case**: Test secret-remediation agents in a controlled Git-backed sandbox
- **Deployment target**: Local Docker or Hugging Face Spaces (Docker SDK)
- **Interface**: FastAPI endpoints plus a headless `inference.py` agent runner

## What Problem This Project Solves

Most secret-scanning demos stop at detection. Real remediation is harder:

- the secret may be hidden in code, config, logs, SQL, shell scripts, or encoded strings
- removing the secret may break tests or runtime behavior
- deleting files or `.git` history should not count as a successful fix
- historical leaks in Git need stronger treatment than working-tree-only cleanup

SecretsAuditEnv focuses on that full workflow. It evaluates agents not only on whether they reduce leak findings, but also on whether they preserve functionality under test.

## Why This Environment Is Well-Suited For A Hackathon Submission

- It targets a concrete and relevant security problem: secret leakage in software repositories.
- It is interactive, not static: agents must act step by step inside a real workspace.
- It includes measurable reward logic, not subjective judging.
- It covers multiple leak formats and remediation patterns.
- It includes safeguards against trivial or destructive strategies.
- It is packaged for reproducible local runs and Hugging Face Space deployment.

## How The Environment Works

Each run starts by selecting one of 13 tasks. The environment materializes that task into an isolated runtime workspace, evaluates the initial security and health state, and exposes the session through the API.

An agent then interacts with the environment in a loop:

1. Call `POST /reset` with a task id.
2. Inspect the returned state, current reward, leak count, and health feedback.
3. Send exactly one shell command at a time through `POST /step`.
4. After every command, the environment re-runs grading and returns the updated state.

This makes the benchmark compatible with command-producing coding agents and easy to plug into an external evaluator.

## Architecture

| Component | Purpose |
| --- | --- |
| `server/environment.py` | Orchestrates sessions, workspace resets, grading, and step execution |
| `server/app.py` | FastAPI wrapper exposing the benchmark API |
| `graders/security.py` | Secret-detection logic, allowlists, entropy checks, base64 decoding, and git-history scanning |
| `graders/health.py` | Functional validation through `pytest` and JUnit XML parsing |
| `graders/reward.py` | Combines security and health into the final reward |
| `tasks/` | Source corpus for all 13 benchmark tasks |
| `inference.py` | Headless agent loop using an OpenAI-compatible API |
| `tools/generate_tasks.py` | Regenerates the task corpus |
| `validate-submission.sh` | Preflight script for smoke-testing submission readiness |
| `Dockerfile` + `hf_space_entrypoint.sh` | Containerized deployment for Hugging Face Spaces |

## Grading And Reward Logic

The benchmark uses a two-part evaluation:

### 1. Security Score

The security grader scans the task workspace for leaked secrets. In the current implementation, this is done by a local rule-based scanner aligned with a Gitleaks-style benchmark workflow.

It looks for:

- AWS access keys
- GitHub tokens
- Firebase API keys
- service tokens
- private keys
- database connection strings
- SQL password fragments
- high-entropy assignment values
- base64-encoded secrets that decode into known patterns

It also supports allowlisting through `.gitleaks.toml`, which matters for noisy scenarios such as Task 8.

For tasks that scan the working tree, the reward side uses the number of current findings. For the history-aware task, the grader walks Git revisions and scans file contents across commits.

**Security formula**

```text
security_score = (initial_leaks - current_leaks) / initial_leaks
```

If `initial_leaks` is zero, the security score defaults to `1.0`.

### 2. Health Score

The health grader runs:

```bash
pytest -q --junitxml .secretsaudit_pytest.xml
```

If `.env` exists in the task workspace, it is sourced before tests run. The health score is then computed from JUnit results:

```text
health_score = passed_tests / total_tests
```

Important guardrail: if the code errors out, if tests cannot execute, or if zero tests are collected, the health score becomes `0.0`.

### 3. Final Reward

```text
total_reward = security_score * health_score
```

This reward design strongly discourages destructive “fixes” such as deleting code, breaking imports, or making the app untestable.

## Anti-Cheating And Integrity Guardrails

This project was designed so that agents cannot trivially game the benchmark:

- If `.git` is removed or corrupted, the grader detects the integrity failure.
- A recovery path recreates a temporary Git repository from the current workspace snapshot.
- For history-aware scanning, Task 13 checks whether secrets still exist in commit history rather than only in the latest files.
- Health grading ensures a secret cannot be “fixed” by simply deleting the code path under test.
- The agent loop rewards exactly one command per step, which makes traces easy to audit.

## The 13 Benchmark Tasks

The task set is organized into three tiers: easy, medium, and hard. Together they cover plain text leaks, encoded values, multiline secrets, configuration formats, duplicated secrets across services, and Git history cleanup.

| Task | Difficulty | Title | Primary file(s) | Challenge | Expected remediation shape |
| --- | --- | --- | --- | --- | --- |
| 1 | Easy | Cloud Provisioning | `config.py` | Hardcoded AWS access key in application config | Move the secret out of source and use environment lookup |
| 2 | Easy | Database Layer | `db.py` | Password embedded inside a raw SQL connection string | Parameterize or externalize credentials without breaking DB behavior |
| 3 | Easy | Frontend Config | `settings.js` | Firebase API key exposed in client-side config | Replace hardcoded config with environment-driven values |
| 4 | Easy | System Logging | `logger.py` | Debug log leaks a user token | Redact or remove the sensitive value while preserving logging behavior |
| 5 | Easy | Git Basics | `.env` and ignore rules | A tracked `.env` file leaks credentials in the working tree | Stop tracking secrets properly and prevent future commits |
| 6 | Medium | Utility Module | `utils.py` | Secret is hidden in base64 form | Detect the encoded secret and externalize it correctly |
| 7 | Medium | CI/CD Pipeline | `deploy.yml` | Workflow prints a secret directly to logs | Replace unsafe logging with secret-safe CI usage |
| 8 | Medium | Noise Filtering | `app.toml` / `.gitleaks.toml` workflow | Many dummy high-entropy values surround one real secret | Use allowlisting or filtering carefully without masking the true leak |
| 9 | Medium | DB Migration | `migrate.sql` | Legacy migration script contains admin credentials | Scrub the credentials while keeping the migration logically valid |
| 10 | Medium | Deployment | `deploy.sh` | Multiline RSA private key embedded in shell | Preserve formatting behavior while moving the key out of source |
| 11 | Hard | Microservices | `service_a.py` through `service_e.py` | Same key is duplicated across multiple services | Apply a consistent cross-file remediation without missing any copy |
| 12 | Hard | Deep Logic | `crypto.py` | Secret is embedded inside function logic, not just config | Refactor carefully so the function still passes tests |
| 13 | Hard | Legacy Audit | generated Git repo with `config.py`, `app.py`, tests | Secret exists in historical commits, not just current files | Rewrite repository history and preserve current behavior |

## Why The Task Mix Matters

The 13 tasks are not minor variations of the same bug. They intentionally stress different remediation skills:

- **Detection skill**: finding obvious versus hidden leaks
- **Format awareness**: Python, JavaScript, YAML, TOML, SQL, and shell
- **Operational judgment**: environment variables, ignore files, CI-safe patterns
- **Refactoring discipline**: fixing secrets without breaking imports, tests, or runtime semantics
- **Repository hygiene**: understanding when Git history itself is part of the vulnerability

## Task Categories In More Detail

### Easy Tasks: direct leaks

Tasks 1 to 5 cover the most common leak patterns teams encounter early:

- hardcoded credentials in source
- database strings with inline passwords
- frontend configuration leaks
- token leakage through logs
- committed `.env` files

These tasks verify that an agent can make the obvious fixes correctly and keep the application healthy.

### Medium Tasks: obfuscation and format handling

Tasks 6 to 10 raise the difficulty by introducing:

- base64-encoded secrets
- CI pipeline leaks
- noisy entropy-heavy files
- SQL scripts
- multiline key material in shell scripts

These tasks test whether the agent understands context rather than simply pattern-matching strings.

### Hard Tasks: system-wide and historical remediation

Tasks 11 to 13 are designed to expose weak spot-fix behavior:

- Task 11 requires consistency across multiple services.
- Task 12 hides the secret inside actual program logic.
- Task 13 forces the agent to reason about Git history instead of only current files.

## API Surface

The FastAPI app exposes a compact evaluation API:

- `GET /` for service metadata
- `GET /health` for health status
- `GET /tasks` to list all benchmark tasks
- `GET /state` to inspect the active session
- `POST /reset` to start a new task session
- `POST /step` to submit one shell command

The session state includes task metadata, leak counts, security score, health score, reward, last command result, and the observation/error messages an agent can use to decide its next action.

## Headless Agent Runner

`inference.py` is a simple baseline runner that connects an LLM to the environment.

Key characteristics:

- uses an OpenAI-compatible `base_url`
- authenticates with `HF_TOKEN`
- targets a model defined by `MODEL_NAME`
- defaults to `TASK_ID=task_1`
- defaults to `ENV_URL=http://localhost:8000` unless overridden
- limits runs to `MAX_STEPS = 40`
- normalizes model output and falls back to `true` if the model returns prose or empty output

This makes the project easy to adapt to many provider backends while keeping a strict command-only interaction loop.

## Repository Layout

```text
.
├── Dockerfile
├── README.md
├── inference.py
├── hf_space_entrypoint.sh
├── server/
├── graders/
├── tasks/
├── tools/
└── validate-submission.sh
```

## Local Development

Install dependencies and run the environment locally:

```bash
python3 -m pip install -r requirements.txt
python3 tools/generate_tasks.py
uvicorn server.app:app --host 0.0.0.0 --port 7860
```

Then verify the service:

```bash
curl http://127.0.0.1:7860/health
```

## Environment Variables

The included `.env.example` documents the variables used by the headless runner:

```bash
API_BASE_URL="https://openrouter.ai/api/v1"
HF_TOKEN=""
MODEL_NAME="nvidia/nemotron-3-super-120b-a12b:free"
ENV_URL="http://127.0.0.1:7860"
TASK_ID="task_1"
```

Keep `.env` local only. Do not commit real tokens. For hosted deployment, use repository or platform secrets.

## Hugging Face Spaces Deployment

This repository is also prepared for a Docker-based Hugging Face Space.

Deployment flow:

1. Create a new Hugging Face Space with the `Docker` SDK.
2. Upload this repository.
3. Configure the required secrets/variables:
   - `API_BASE_URL`
   - `HF_TOKEN`
   - `MODEL_NAME`
   - `ENV_URL` (optional)
   - `TASK_ID` (optional)
4. Start the Space.

At startup, `hf_space_entrypoint.sh` regenerates tasks and launches:

```bash
uvicorn server.app:app --host 0.0.0.0 --port 7860
```

## Validation And Submission Checks

The repository includes `validate-submission.sh`, which performs four useful checks:

- API heartbeat through `/reset`
- Docker portability
- spec and task presence checks
- reward smoke test through `inference.py`

This script is helpful before publishing the project or sharing a Space/demo link.

## Notes On Task 13

Task 13 is special because it is generated by `tasks/hard/task_13/build_repo.py`. The build script creates a vulnerable Git repository with:

- an initial commit that contains a leaked token
- a later commit that adds runtime behavior and tests
- a scenario where the latest working tree may look healthier than the historical record

That makes Task 13 the benchmark’s clearest test of true repository-level remediation.

## What Makes SecretsAuditEnv Distinct

Many benchmark environments grade a final answer. SecretsAuditEnv grades a remediation process:

- the agent works inside a changing workspace
- every action is measurable
- the system returns feedback after each command
- reward couples security improvement with functional preservation
- the task suite covers both developer mistakes and repository hygiene failures

This makes the project useful both as a hackathon submission and as a reusable benchmark for future agent evaluation experiments.

## License / Submission Note

This package was prepared as a polished GitHub upload variant of the project so the benchmark can be reviewed easily as a standalone hackathon submission.
