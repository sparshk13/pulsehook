from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    DATABASE_URL: str = "postgresql+asyncpg://pulsehook:pulsehook@localhost:5432/pulsehook"
    REDIS_URL: str = "redis://localhost:6379/0"
    WORKER_POLL_INTERVAL: float = 1.0
    WORKER_LEASE_SECONDS: int = 30
    MAX_RETRIES: int = 5
    BREAKER_THRESHOLD: int = 5
    BREAKER_TTL: int = 60
    REPLAY_WINDOW_SECONDS: int = 300
    MAX_PAYLOAD_BYTES: int = 1_048_576  # 1 MiB
    INBOUND_RATE_LIMIT_RPS: int | None = None
    STREAM_MAXLEN: int = 1000
    ALLOW_PRIVATE_TARGETS: bool = False
    # Comma-separated key:owner pairs, e.g. "ph_live_abc:team-a,ph_live_xyz:team-b"
    API_KEYS: str = "ph_dev_default_key:default"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
