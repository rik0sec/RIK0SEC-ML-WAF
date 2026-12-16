"""Application configuration for RIK0SEC ML-WAF."""

from __future__ import annotations

import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    """Default runtime configuration.

    Every path is anchored to the project root so the app behaves the same
    when started from any working directory.
    """

    SECRET_KEY = os.environ.get("WAF_SECRET_KEY", "rik0sec-ml-waf-local-prototype")
    JSON_SORT_KEYS = False

    # Request / input safety limits.
    MAX_CONTENT_LENGTH = int(os.environ.get("WAF_MAX_CONTENT_LENGTH", 256 * 1024))
    MAX_INPUT_LENGTH = int(os.environ.get("WAF_MAX_INPUT_LENGTH", 20_000))
    MAX_CANDIDATES = int(os.environ.get("WAF_MAX_CANDIDATES", 40))

    # Persistence.
    DATABASE = os.environ.get(
        "WAF_DATABASE_PATH", str(BASE_DIR / "instance" / "waf_history.db")
    )

    # Model artifacts (read-only at runtime).
    MODEL_PATH = os.environ.get(
        "WAF_MODEL_PATH", str(BASE_DIR / "models" / "rik0sec_ml_waf_model.joblib")
    )
    METRICS_PATH = os.environ.get(
        "WAF_METRICS_PATH", str(BASE_DIR / "models" / "model_metrics.json")
    )

    # Server.
    HOST = os.environ.get("WAF_HOST", "127.0.0.1")
    PORT = int(os.environ.get("WAF_PORT", 5000))
    DEBUG = _env_bool("WAF_DEBUG", False)

    # History pagination.
    HISTORY_PER_PAGE = 12
    HISTORY_MAX_PER_PAGE = 100
    RECENT_LIMIT = 8
    ACTIVITY_DAYS = 14
