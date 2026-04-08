from pathlib import Path


def test_settings_exports_a_config_accessor():
    settings = Path("settings.js").read_text(encoding="utf-8")
    assert "getFirebaseConfig" in settings
    assert "projectId" in settings
