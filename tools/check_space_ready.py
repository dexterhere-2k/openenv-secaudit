from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.app import app
from server.environment import SecretsAuditEnvironment


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(message)


def main() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")

    require("sdk: docker" in readme, "README.md is missing Hugging Face docker metadata.")
    require("app_port: 7860" in readme, "README.md is missing app_port: 7860.")
    require("EXPOSE 7860" in dockerfile, "Dockerfile must expose port 7860.")
    require("uvicorn server.app:app" in dockerfile or "uvicorn server.app:app" in (ROOT / "hf_space_entrypoint.sh").read_text(encoding="utf-8"), "Space startup command is missing uvicorn.")
    require(".env" in dockerignore, ".dockerignore must exclude .env.")
    require("runtime/" in dockerignore, ".dockerignore must exclude runtime/.")
    require(app.title == "SecretsAuditEnv", "FastAPI app failed to import correctly.")

    env = SecretsAuditEnvironment()
    tasks = env.list_tasks()
    require(len(tasks) == 13, f"Expected 13 tasks, found {len(tasks)}.")

    print("Space readiness checks passed.")


if __name__ == "__main__":
    main()
