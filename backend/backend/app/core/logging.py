"""Logging initialization helpers for the SecureAI backend."""

import logging
import logging.config

from app.config import Settings


def setup_logging(settings: Settings) -> logging.Logger:
    """Apply the configured logging dictionary and return the main application logger."""
    logging.config.dictConfig(settings.get_logging_config())
    return logging.getLogger("secureai")
