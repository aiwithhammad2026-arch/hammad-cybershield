import pytest

from app.core.config import get_settings


def test_invalid_app_env_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "staging")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    get_settings.cache_clear()

    with pytest.raises(ValueError, match="APP_ENV must be development, test, or production"):
        get_settings()


def test_empty_allowed_hosts_falls_back_to_local_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.setenv("ALLOWED_HOSTS", "   ")
    get_settings.cache_clear()

    settings = get_settings()
    assert settings.allowed_hosts == ["localhost", "127.0.0.1"]


def test_extra_env_settings_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.setenv("APP_URL", "http://localhost:5173")
    monkeypatch.setenv("REPORTS_DIR", "./data/reports")
    monkeypatch.setenv("AI_MODEL", "test-model")
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:11434")
    monkeypatch.setenv("GEMINI_API_KEY", "dummy")
    monkeypatch.setenv("VITE_API_MODE", "mock")
    get_settings.cache_clear()

    settings = get_settings()
    assert settings.app_env == "test"


def test_allow_registration_defaults_to_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALLOW_REGISTRATION", raising=False)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    get_settings.cache_clear()

    settings = get_settings()
    assert settings.allow_registration is False
