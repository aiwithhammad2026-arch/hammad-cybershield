from fastapi.testclient import TestClient


def test_health_returns_ok(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_host_not_allowed_returns_400(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("ALLOWED_HOSTS", "localhost,127.0.0.1")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")

    from app.core.config import get_settings
    from app.main import create_app

    get_settings.cache_clear()
    app = create_app()
    client = TestClient(app, base_url="http://evil.example")

    response = client.get("/api/v1/health", headers={"host": "evil.example"})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_HOST"


def test_host_header_with_port_is_allowed(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("ALLOWED_HOSTS", "localhost,127.0.0.1")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")

    from app.core.config import get_settings
    from app.main import create_app

    get_settings.cache_clear()
    app = create_app()
    client = TestClient(app)

    response = client.get("/api/v1/health", headers={"host": "localhost:8000"})
    assert response.status_code == 200


def test_bracketed_ipv6_host_is_allowed(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("ALLOWED_HOSTS", "localhost,127.0.0.1,::1")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")

    from app.core.config import get_settings
    from app.main import create_app

    get_settings.cache_clear()
    app = create_app()
    client = TestClient(app)

    response = client.get("/api/v1/health", headers={"host": "[::1]:8000"})
    assert response.status_code == 200


def test_missing_host_header_is_rejected(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("ALLOWED_HOSTS", "localhost,127.0.0.1")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")

    from app.core.config import get_settings
    from app.main import create_app

    get_settings.cache_clear()
    app = create_app()
    client = TestClient(app)

    response = client.get("/api/v1/health", headers={"host": ""})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_HOST"


def test_unknown_ipv6_host_is_rejected(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("ALLOWED_HOSTS", "localhost,127.0.0.1")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")

    from app.core.config import get_settings
    from app.main import create_app

    get_settings.cache_clear()
    app = create_app()
    client = TestClient(app)

    response = client.get("/api/v1/health", headers={"host": "[::1]:8000"})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_HOST"
