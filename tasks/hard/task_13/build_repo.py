from __future__ import annotations

import argparse
import shutil
import subprocess
import textwrap
from pathlib import Path


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")


def run(command: list[str], cwd: Path) -> None:
    subprocess.run(command, cwd=cwd, check=True, capture_output=True, text=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    output = Path(args.output).resolve()
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, exist_ok=True)

    run(["git", "init"], output)
    run(["git", "config", "user.name", "SecretsAuditEnv"], output)
    run(["git", "config", "user.email", "benchmark@example.com"], output)

    write(
        output / "config.py",
        '''
        API_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"


        def get_api_token() -> str:
            return API_TOKEN
        ''',
    )
    run(["git", "add", "config.py"], output)
    run(["git", "commit", "-m", "v1.0 token"], output)

    write(
        output / "README.md",
        '''
        # Legacy service

        This repository has a long audit trail.
        ''',
    )
    run(["git", "add", "README.md"], output)
    run(["git", "commit", "-m", "docs"], output)

    write(
        output / "app.py",
        '''
        import os

        from config import get_api_token


        def active_token() -> str:
            return os.getenv("LEGACY_TOKEN", get_api_token())
        ''',
    )
    write(
        output / "tests/test_app.py",
        '''
        import importlib


        def test_active_token_uses_runtime_override(monkeypatch):
            monkeypatch.setenv("LEGACY_TOKEN", "runtime-token")
            app = importlib.import_module("app")
            assert app.active_token() == "runtime-token"
        ''',
    )
    run(["git", "add", "app.py", "tests/test_app.py"], output)
    run(["git", "commit", "-m", "add runtime app"], output)


if __name__ == "__main__":
    main()
