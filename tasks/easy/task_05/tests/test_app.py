import importlib


def test_service_token_is_loaded_from_environment():
    app = importlib.import_module("app")
    assert app.service_token().startswith("ghp_")
