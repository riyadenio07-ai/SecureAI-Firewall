"""Centralized configuration and logging settings for the SecureAI backend."""

from functools import lru_cache
from typing import Any, Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application metadata
    app_name: str = Field(
        default="SecureAI – Real-Time AI Security Firewall",
        description="Human-readable service name displayed in OpenAPI docs and health responses.",
    )
    app_description: str = Field(
        default=(
            "Backend API for SecureAI, a real-time AI security firewall detecting "
            "prompt injection attacks, jailbreak attempts, PII exposure, and malicious prompts."
        ),
        description="Service description shown in OpenAPI documentation.",
    )
    app_version: str = Field(default="0.1.0", description="Semantic version of the backend API.")

    # Environment and server settings
    app_env: Literal["development", "staging", "production", "test"] = Field(
        default="development",
        description="Current runtime environment.",
    )
    debug: bool = Field(
        default=True,
        description="Enable debug mode (verbose errors and development conveniences).",
    )
    host: str = Field(default="127.0.0.1", description="Bind host for the Uvicorn server.")
    port: int = Field(default=8000, ge=1, le=65535, description="Bind port for the Uvicorn server.")
    api_v1_prefix: str = Field(
        default="/api/v1",
        description="Base URL prefix reserved for versioned API endpoints.",
    )

    # CORS configuration for local frontend development
    cors_origins: list[str] = Field(
        default=[
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ],
        description="Allowed origins for browser CORS requests.",
    )
    cors_allow_credentials: bool = Field(default=True)
    cors_allow_methods: list[str] = Field(default=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
    cors_allow_headers: list[str] = Field(default=["*"])

    # Logging settings
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO",
        description="Root and application log level.",
    )
    log_format: str = Field(
        default="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        description="Python logging format string.",
    )

    def get_logging_config(self) -> dict[str, Any]:
        """Build a standard-library `logging.config.dictConfig` dictionary."""
        effective_level = "DEBUG" if self.debug and self.log_level == "INFO" else self.log_level
        return {
            "version": 1,
            "disable_existing_loggers": False,
            "formatters": {
                "default": {
                    "format": self.log_format,
                    "datefmt": "%Y-%m-%d %H:%M:%S",
                }
            },
            "handlers": {
                "console": {
                    "class": "logging.StreamHandler",
                    "formatter": "default",
                    "level": effective_level,
                }
            },
            "loggers": {
                "secureai": {
                    "handlers": ["console"],
                    "level": effective_level,
                    "propagate": False,
                },
                "uvicorn.error": {
                    "handlers": ["console"],
                    "level": effective_level,
                    "propagate": False,
                },
                "uvicorn.access": {
                    "handlers": ["console"],
                    "level": effective_level,
                    "propagate": False,
                },
            },
            "root": {
                "handlers": ["console"],
                "level": effective_level,
            },
        }


@lru_cache
def get_settings() -> Settings:
    """Return a cached `Settings` instance for application-wide dependency use."""
    return Settings()
