import secrets
import os
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List

class Settings(BaseSettings):
    APP_ENV: str = "development"
    APP_NAME: str = "SecByte SOC"
    APP_VERSION: str = "1.0.0"
    APP_URL: str = "http://localhost:3000"
    API_URL: str = "http://localhost:8000"
    DEBUG: bool = False

    SECRET_KEY: str = secrets.token_urlsafe(32)
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    SESSION_COOKIE_NAME: str = "secbyte_session"
    SESSION_COOKIE_SECURE: bool = False

    INITIAL_ADMIN_EMAIL: str = "admin@secbyte.local"
    INITIAL_ADMIN_USERNAME: str = "admin"
    INITIAL_ADMIN_PASSWORD: str = secrets.token_urlsafe(32)
    INITIAL_ADMIN_FULLNAME: str = "SecByte Administrator"

    POSTGRES_USER: str = "secbyte"
    POSTGRES_PASSWORD: str = ""
    POSTGRES_DB: str = "secbyte_soc"
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    DATABASE_URL: str = "sqlite+aiosqlite:///./secbyte_dev.db"

    REDIS_ENABLED: bool = False
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_URL: str = "redis://localhost:6379/0"

    PLATFORM_MODE: str = "live"  # "live" or "demo"
    CORS_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000"

    AGENT_ENROLLMENT_TOKEN_SECRET: str = secrets.token_urlsafe(32)
    AGENT_HEARTBEAT_TIMEOUT_SECONDS: int = 60
    METRICS_RETENTION_DAYS: int = 30
    SECURITY_EVENTS_RETENTION_DAYS: int = 90

    PROMETHEUS_URL: str = "http://localhost:9090"
    GRAFANA_URL: str = "http://localhost:3001"
    WAZUH_API_URL: str = "https://localhost:55000"
    WAZUH_API_USER: str = "wazuh"
    WAZUH_API_PASSWORD: str = ""

    SMTP_HOST: str = "localhost"
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM: str = "alerts@secbyte.local"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

settings = Settings()
