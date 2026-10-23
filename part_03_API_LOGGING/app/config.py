"""Environment-backed service configuration."""

from __future__ import annotations

from functools import cached_property
from pathlib import Path
from urllib.parse import quote_plus

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PART3_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Honeypot Event API"
    environment: str = "development"
    root_path: str = ""
    database_url: str = "sqlite:///./runtime/events.sqlite3"
    ingest_api_key: str = Field(default="part3-dev-ingest-change-me", min_length=12)
    analyst_api_key: str = Field(default="part3-dev-analyst-change-me", min_length=12)
    cors_origins: str = "http://127.0.0.1:3000,http://localhost:3000"
    max_batch_size: int = Field(default=500, ge=1, le=2_000)
    ingest_api_key_file: Path | None = None
    analyst_api_key_file: Path | None = None
    postgres_password_file: Path | None = None
    postgres_host: str = "postgres"
    postgres_port: int = 5432
    postgres_user: str = "honeypot"
    postgres_database: str = "honeypot"
    redis_url: str | None = None
    redis_password_file: Path | None = None
    redis_host: str = "redis"
    redis_port: int = 6379
    redis_cache_ttl_seconds: int = Field(default=30, ge=1, le=3600)
    oidc_issuer: str | None = None
    oidc_jwks_url: str | None = None
    oidc_audience: str = "honeypot-dashboard"
    oidc_required_role: str = "honeypot-analyst"
    oidc_read_roles: str = (
        "honeypot-viewer,honeypot-analyst,honeypot-operator,honeypot-admin"
    )
    oidc_export_roles: str = (
        "report-export,honeypot-analyst,honeypot-operator,honeypot-admin"
    )

    @cached_property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @cached_property
    def oidc_read_role_set(self) -> set[str]:
        return self._csv_set(self.oidc_read_roles) or {self.oidc_required_role}

    @cached_property
    def oidc_export_role_set(self) -> set[str]:
        return self._csv_set(self.oidc_export_roles) or {self.oidc_required_role}

    def resolved_ingest_key(self) -> str:
        return self._read_secret(self.ingest_api_key_file) or self.ingest_api_key

    def resolved_analyst_key(self) -> str:
        return self._read_secret(self.analyst_api_key_file) or self.analyst_api_key

    def resolved_database_url(self) -> str:
        password = self._read_secret(self.postgres_password_file)
        if not password:
            return self.database_url
        return (
            f"postgresql+psycopg://{quote_plus(self.postgres_user)}:{quote_plus(password)}"
            f"@{self.postgres_host}:{self.postgres_port}/{quote_plus(self.postgres_database)}"
        )

    def resolved_redis_url(self) -> str | None:
        password = self._read_secret(self.redis_password_file)
        if password:
            return f"redis://:{quote_plus(password)}@{self.redis_host}:{self.redis_port}/0"
        return self.redis_url

    @staticmethod
    def _read_secret(path: Path | None) -> str:
        return path.read_text(encoding="utf-8").strip() if path else ""

    @staticmethod
    def _csv_set(value: str) -> set[str]:
        return {item.strip() for item in value.split(",") if item.strip()}
