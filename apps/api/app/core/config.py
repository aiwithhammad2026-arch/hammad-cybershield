from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[4]
DEFAULT_DB_PATH = ROOT_DIR / "data" / "cybershield.db"


def _default_database_url() -> str:
    return f"sqlite+aiosqlite:///{DEFAULT_DB_PATH.as_posix()}"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: str = Field(default="development", alias="APP_ENV")
    api_host: str = Field(default="127.0.0.1", alias="API_HOST")
    api_port: int = Field(default=8000, alias="API_PORT")
    secret_key: str = Field(default="change-me-to-a-long-random-secret", alias="SECRET_KEY")
    allowed_hosts_raw: str = Field(default="localhost,127.0.0.1", alias="ALLOWED_HOSTS")
    cookie_secure: bool = Field(default=False, alias="COOKIE_SECURE")
    allow_registration: bool = Field(default=False, alias="ALLOW_REGISTRATION")
    database_url: str = Field(default_factory=_default_database_url, alias="DATABASE_URL")

    @field_validator("app_env")
    @classmethod
    def validate_app_env(cls, value: str) -> str:
        normalized = value.lower().strip()
        if normalized not in {"development", "test", "production"}:
            msg = "APP_ENV must be development, test, or production"
            raise ValueError(msg)
        return normalized

    @property
    def allowed_hosts(self) -> list[str]:
        hosts = [host.strip().lower() for host in self.allowed_hosts_raw.split(",") if host.strip()]
        return hosts or ["localhost", "127.0.0.1"]

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"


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
    return settings
