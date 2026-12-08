"""Settings loaded from environment (.env). No secrets are hardcoded."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINELX_", env_file=".env", extra="ignore")

    env: str = "development"  # development | production | test
    database_url: str = "sqlite:///./data/sentinelx.db"
    redis_url: str = ""  # optional; used for health checks only (see docs/ARCHITECTURE.md)
    secret_key: str = ""  # JWT signing key (required in production)
    fernet_keys: str = ""  # comma-separated Fernet keys; first encrypts, all decrypt
    admin_username: str = "admin"
    admin_password: str = ""  # if empty in development, a random one is generated and shown once
    cors_origins: str = ""  # comma-separated allowed origins; empty = same-origin only
    token_minutes: int = 60
    demo_mode: bool = True
    ingest_queue_max: int = 20000
    ingest_batch_max: int = 1000
    ingest_rate_per_min: int = 600  # requests per server key per minute
    max_upload_mb: int = 10
    retention_days: int = 30
    offline_after_seconds: int = 120
    off_hours: str = "0-5"  # unusual login hours (server local time, inclusive)
    models_dir: str = "./models"
    ghost_url: str = ""  # base URL of the independent Ghost Event Informer, e.g. https://ghost.internal:9000
    ghost_secrets: str = ""  # JSON {"app": "...", "db-agent": "...", "backend-agent": "...", "unified-agent": "..."} (one secret per identity)
    ghost_status_token: str = ""  # read-only status token (cannot read evidence or administer Ghost)
    control_secret: str = ""  # shared ONLY with Ghost; authorises signed containment commands
    control_state: str = "./data/control_state.json"
    reconcile_minutes: int = 30  # default; persisted override lives in the settings table

    @property
    def is_prod(self) -> bool:
        return self.env == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
