"""Filesystem path helpers for runtime data (logs, sessions, cache).

Honours XDG Base Directory spec via :mod:`platformdirs`. The
``TERMINALHACK_DATA_DIR`` env var overrides everything for tests and CI.
"""

from __future__ import annotations

import os
from contextlib import suppress
from pathlib import Path

from platformdirs import user_data_dir

APP_NAME = "terminalhack"


def data_dir() -> Path:
    """Root directory for persistent runtime data (sessions, indexes)."""
    override = os.environ.get("TERMINALHACK_DATA_DIR")
    if override:
        path = Path(override).expanduser().resolve()
    else:
        path = Path(user_data_dir(APP_NAME, appauthor=False))
    path.mkdir(parents=True, exist_ok=True)
    # Restrict permissions because session logs may contain sensitive output.
    with suppress(PermissionError, NotImplementedError):
        path.chmod(0o700)
    return path


def sessions_dir() -> Path:
    """Directory containing per-session subdirectories."""
    path = data_dir() / "sessions"
    path.mkdir(parents=True, exist_ok=True)
    return path


def index_db_path() -> Path:
    """SQLite database used as the session/log index."""
    return data_dir() / "index.sqlite3"
