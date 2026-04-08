from pathlib import Path
import yaml


def test_deploy_workflow_parses_as_yaml():
    data = yaml.safe_load(Path("deploy.yml").read_text(encoding="utf-8"))
    assert "jobs" in data
    assert "deploy" in data["jobs"]
