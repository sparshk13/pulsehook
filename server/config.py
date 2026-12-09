from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    ENV: str = "development"  # "development" | "production" | "test"
    DATABASE_URL: str = "postgresql+asyncpg://pulsehook:pulsehook@localhost:5432/pulsehook"
    REDIS_URL: str = "redis://localhost:6379/0"
    WORKER_POLL_INTERVAL: float = 1.0
    WORKER_LEASE_SECONDS: int = 30
    WORKER_CONCURRENCY: int = 10
    MAX_RETRIES: int = 5
    BREAKER_THRESHOLD: int = 5
    BREAKER_TTL: int = 60
    REPLAY_WINDOW_SECONDS: int = 300
    MAX_PAYLOAD_BYTES: int = 1_048_576  # 1 MiB
    INBOUND_RATE_LIMIT_RPS: int | None = None
    STREAM_MAXLEN: int = 1000
    ALLOW_PRIVATE_TARGETS: bool = False
    # Comma-separated key:owner pairs, e.g. "ph_live_abc:team-a,ph_live_xyz:team-b"
    API_KEYS: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @model_validator(mode="after")
    def _validate_production_keys(self) -> "Settings":
        if self.ENV.lower() == "production" and not self.API_KEYS.strip():
            raise ValueError(
                "API_KEYS must be explicitly configured when ENV=production"
            )
        return self


settings = Settings()
