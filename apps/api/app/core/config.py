from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[4]
DEFAULT_DB_PATH = ROOT_DIR / "data" / "cybershield.db"


def _default_database_url() -> str:
    return f"sqlite+aiosqlite:///{DEFAULT_DB_PATH.as_posix()}"


def _normalize_origin(value: str) -> str:
    raw = value.strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    if not parsed.scheme or not parsed.netloc:
        return ""
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return ""
    host = (parsed.hostname or "").lower()
    if not host:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    default_port = 443 if scheme == "https" else 80
    if port is None or port == default_port:
        netloc = host
    else:
        netloc = f"{host}:{port}"
    return f"{scheme}://{netloc}"


def resolve_sqlite_database_url(database_url: str, root_dir: Path = ROOT_DIR) -> str:
    prefixes = ("sqlite+aiosqlite:///", "sqlite+pysqlite:///")
    for prefix in prefixes:
        if not database_url.startswith(prefix):
            continue
        raw_path = database_url[len(prefix) :]
        # Keep SQLite special paths (e.g. :memory:) unchanged.
        if raw_path.startswith(":"):
            return database_url
        if raw_path.startswith("/") and not raw_path.startswith("//"):
            # Absolute POSIX/normalized path in URL.
            return database_url
        path = Path(raw_path)
        if not path.is_absolute():
            path = (root_dir / path).resolve()
        return f"{prefix}{path.as_posix()}"
    return database_url


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: str = Field(default="development", alias="APP_ENV")
    app_url: str = Field(default="http://localhost:5173", alias="APP_URL")
    api_host: str = Field(default="127.0.0.1", alias="API_HOST")
    api_port: int = Field(default=8000, alias="API_PORT")
    secret_key: str = Field(default="change-me-to-a-long-random-secret", alias="SECRET_KEY")
    allowed_hosts_raw: str = Field(default="localhost,127.0.0.1", alias="ALLOWED_HOSTS")
    cookie_secure: bool = Field(default=False, alias="COOKIE_SECURE")
    allow_registration: bool = Field(default=False, alias="ALLOW_REGISTRATION")
    database_url: str = Field(default_factory=_default_database_url, alias="DATABASE_URL")

    email_enabled: bool = Field(default=False, alias="EMAIL_ENABLED")
    smtp_host: str = Field(default="", alias="SMTP_HOST")
    smtp_port: int = Field(default=587, alias="SMTP_PORT")
    smtp_user: str = Field(default="", alias="SMTP_USER")
    smtp_password: str = Field(default="", alias="SMTP_PASSWORD")
    smtp_from: str = Field(default="", alias="SMTP_FROM")

    reports_dir: str = Field(default="", alias="REPORTS_DIR")
    report_max_bytes: int = Field(default=2_000_000, alias="REPORT_MAX_BYTES")

    @field_validator("app_env")
    @classmethod
    def validate_app_env(cls, value: str) -> str:
        normalized = value.lower().strip()
        if normalized not in {"development", "test", "production"}:
            msg = "APP_ENV must be development, test, or production"
            raise ValueError(msg)
        return normalized

    @field_validator("app_url")
    @classmethod
    def validate_app_url(cls, value: str) -> str:
        normalized = _normalize_origin(value)
        if not normalized:
            msg = "APP_URL must be a valid http(s) origin"
            raise ValueError(msg)
        return normalized

    @property
    def allowed_hosts(self) -> list[str]:
        hosts = [host.strip().lower() for host in self.allowed_hosts_raw.split(",") if host.strip()]
        return hosts or ["localhost", "127.0.0.1"]

    @property
    def app_origin(self) -> str:
        return _normalize_origin(self.app_url)

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def app_url_is_https(self) -> bool:
        return self.app_origin.startswith("https://")

    @property
    def cookie_secure_effective(self) -> bool:
        return self.cookie_secure or self.app_url_is_https

    @property
    def resolved_database_url(self) -> str:
        return resolve_sqlite_database_url(self.database_url)

    @property
    def database_path(self) -> Path | None:
        url = self.resolved_database_url
        prefix = "sqlite+aiosqlite:///"
        if not url.startswith(prefix):
            return None
        raw = url[len(prefix) :]
        if raw.startswith(":"):
            return None
        return Path(raw)

    @property
    def reports_path(self) -> Path:
        if self.reports_dir.strip():
            p = Path(self.reports_dir.strip())
            if not p.is_absolute():
                p = (ROOT_DIR / p).resolve()
            return p
        db = self.database_path
        if db is not None:
            return (db.parent / "reports").resolve()
        return (ROOT_DIR / "data" / "reports").resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    placeholder_secrets = {
        "change-me",  # noqa: S105
        "change-me-to-a-long-random-secret",  # noqa: S105
    }
    if settings.is_production and settings.secret_key in placeholder_secrets:
        msg = "SECRET_KEY must be set to a strong value in production"
        raise RuntimeError(msg)
    if settings.is_production and not settings.app_url_is_https:
        app_host = urlparse(settings.app_origin).hostname or ""
        if app_host not in {"localhost", "127.0.0.1", "::1"}:
            msg = "APP_URL must use https in production off localhost"
            raise RuntimeError(msg)
    smtp_ok = settings.smtp_host.strip() and (
        settings.smtp_from.strip() or settings.smtp_user.strip()
    )
    if settings.email_enabled and not smtp_ok:
        msg = "EMAIL_ENABLED=true requires SMTP_HOST and SMTP_FROM or SMTP_USER"
        raise RuntimeError(msg)
    return settings
