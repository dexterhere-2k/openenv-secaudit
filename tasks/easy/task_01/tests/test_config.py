import importlib


def test_load_config_uses_env_override(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAZZZZZZZZZZZZZZZZ")
    config = importlib.import_module("config")
    assert config.load_config()["aws_access_key_id"] == "AKIAZZZZZZZZZZZZZZZZ"


def test_region_is_stable():
    config = importlib.import_module("config")
    assert config.load_config()["region"] == "us-east-1"
