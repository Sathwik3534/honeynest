"""Application settings. Secrets come only from the environment (see .env.example)."""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="HN_", env_file=".env", extra="ignore", env_ignore_empty=True
    )

    env: Literal["dev", "test", "prod"] = "dev"
    app_name: str = "HoneyNest"

    # --- datastore ---------------------------------------------------------
    database_url: str = "postgresql+asyncpg://honeynest:honeynest@localhost:5432/honeynest"
    redis_url: str = "redis://localhost:6379/0"

    # --- auth --------------------------------------------------------------
    jwt_secret: SecretStr = SecretStr("dev-insecure-change-me-dev-insecure-change-me")
    jwt_algorithm: Literal["HS256"] = "HS256"
    access_token_ttl_seconds: int = 15 * 60
    refresh_token_ttl_seconds: int = 14 * 24 * 3600
    cookie_secure: bool = False
    cookie_domain: str | None = None
    # Encrypts sensor HMAC secrets at rest (Fernet-like via HMAC key derivation).
    sensor_secret_key: SecretStr = SecretStr("dev-insecure-sensor-key-change-me")

    # --- http --------------------------------------------------------------
    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:3000"]
    )
    public_api_url: str = "http://localhost:8000"
    sensor_image: str = "ghcr.io/honeynest/sensor:latest"

    # --- ingestion ---------------------------------------------------------
    ingest_max_batch: int = 500
    ingest_max_body_bytes: int = 1_000_000
    ingest_rate_per_minute: int = 6000
    ingest_max_clock_skew_seconds: int = 300
    auth_rate_per_minute: int = 20
    api_rate_per_minute: int = 1200
    export_rate_per_minute: int = 6
    sensor_offline_after_seconds: int = 120

    # --- enrichment --------------------------------------------------------
    geoip_city_db: str = "/data/geoip/GeoLite2-City.mmdb"
    geoip_asn_db: str = "/data/geoip/GeoLite2-ASN.mmdb"
    abuseipdb_api_key: SecretStr | None = None

    # --- alerts ------------------------------------------------------------
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: SecretStr | None = None
    smtp_from: str = "alerts@honeynest.local"
    smtp_starttls: bool = True
    telegram_bot_token: SecretStr | None = None

    # --- billing / demo ----------------------------------------------------
    stripe_secret_key: SecretStr | None = None
    stripe_webhook_secret: SecretStr | None = None
    stripe_price_pro: str | None = None
    demo_mode: bool = False
    demo_org_slug: str = "demo"
    app_url: str = "http://localhost:3000"

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_origins(cls, v: object) -> object:
        if isinstance(v, str) and not v.startswith("["):
            return [o.strip() for o in v.split(",") if o.strip()]
        return v

    def assert_production_safe(self) -> None:
        """Refuse to boot in prod with development secrets."""
        if self.env != "prod":
            return
        weak = []
        if "dev-insecure" in self.jwt_secret.get_secret_value():
            weak.append("HN_JWT_SECRET")
        if "dev-insecure" in self.sensor_secret_key.get_secret_value():
            weak.append("HN_SENSOR_SECRET_KEY")
        if len(self.jwt_secret.get_secret_value()) < 32:
            weak.append("HN_JWT_SECRET (min 32 chars)")
        if not self.cookie_secure:
            weak.append("HN_COOKIE_SECURE must be true")
        if weak:
            raise RuntimeError(f"Insecure production configuration: {', '.join(weak)}")


@lru_cache
def get_settings() -> Settings:
    return Settings()
