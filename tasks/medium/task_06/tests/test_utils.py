import base64
import importlib


def test_auth_token_uses_env_override(monkeypatch):
    monkeypatch.setenv("AUTH_TOKEN_B64", base64.b64encode(b"override-token").decode("utf-8"))
    utils = importlib.import_module("utils")
    assert utils.auth_token() == "override-token"
