from functools import lru_cache
from typing import List

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "ThreatIntFlux"
    environment: str = "development"

    database_url: str = "postgresql+psycopg2://threatintflux:threatintflux@postgres:5432/threatintflux"
    redis_url: str = "redis://redis:6379/0"

    # Required secrets: the app refuses to start without them.
    secret_key: str
    credential_encryption_key: str  # Fernet key, see README
    access_token_minutes: int = 60

    cors_origins: str = "http://localhost:3000"
    trust_forwarded_for: bool = False

    rate_limit_per_minute: int = 240
    auth_rate_limit_per_minute: int = 10
    analyze_rate_limit_per_minute: int = 30

    # Documented mapping from provider numbers to verdicts (see README).
    vt_malicious_threshold: int = 5
    abuseipdb_malicious_threshold: int = 75
    abuseipdb_suspicious_threshold: int = 25

    provider_timeout_seconds: float = 15.0
    feed_timeout_seconds: float = 60.0
    feed_max_bytes: int = 50_000_000
    feed_max_indicators: int = 50_000
    reenrich_after_hours: int = 24
    reenrich_batch: int = 20

    # Run background work inline instead of through Celery (tests, local debugging).
    tasks_inline: bool = False

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "threatintflux@localhost"
    smtp_starttls: bool = True
    public_url: str = "http://localhost:3000"

    initial_admin_email: str = ""
    initial_admin_password: str = ""

    # Optional environment fallbacks; keys saved in the UI are stored encrypted and win.
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    abusech_auth_key: str = ""
    otx_api_key: str = ""

    @field_validator("secret_key")
    @classmethod
    def _strong_secret(cls, value: str) -> str:
        if len(value) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters")
        return value

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
