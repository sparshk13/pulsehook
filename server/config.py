from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    DATABASE_URL: str = "postgresql+asyncpg://pulsehook:pulsehook@localhost:5432/pulsehook"
    REDIS_URL: str = "redis://localhost:6379/0"
    WORKER_POLL_INTERVAL: float = 1.0
    MAX_RETRIES: int = 5
    BREAKER_THRESHOLD: int = 5
    BREAKER_TTL: int = 60
    REPLAY_WINDOW_SECONDS: int = 300

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
