"""Runtime configuration for Voscus Core."""

import os


class Config:
    """Default Flask configuration."""

    VOSCUS_ENV = os.getenv("VOSCUS_ENV", "local")
    JSON_SORT_KEYS = False

