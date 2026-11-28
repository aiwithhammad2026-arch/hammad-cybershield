import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings


@pytest.mark.parametrize(
    "secret",
    ["change-me", "change-me-to-a-long-random-secret"],
)
def test_placeholder_secret_keys_refused_in_production(
    monkeypatch: pytest.MonkeyPatch, secret: str
) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", secret)
    monkeypatch.setenv("ALLOWED_HOSTS", "localhost,127.0.0.1")
    get_settings.cache_clear()

    with pytest.raises(
        RuntimeError, match="SECRET_KEY must be set to a strong value in production"
    ):
        get_settings()


def test_api_docs_disabled_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("APP_URL", "https://testserver")
    monkeypatch.setenv("SECRET_KEY", "a-real-long-random-secret-value-for-tests")
    monkeypatch.setenv("ALLOWED_HOSTS", "testserver,localhost,127.0.0.1")
    get_settings.cache_clear()

    from app.main import create_app

    app = create_app()
    client = TestClient(app)

    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404
