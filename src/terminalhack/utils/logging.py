"""Structured logging configuration shared by CLI and TUI surfaces.

Uses ``structlog`` with ``RichHandler`` for human-readable console logs while
keeping a JSON-ready event dict suitable for forwarding to log files. Logs
SHOULD never include passwords, tokens, or raw command output - callers must
redact sensitive fields before logging.
"""

from __future__ import annotations

import logging
import os
import sys
from typing import Any, cast

import structlog
from rich.console import Console
from rich.logging import RichHandler

_CONFIGURED = False


def _redact_processor(
    _logger: Any, _method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """Last-line defence against accidental secret leakage.

    Strips obvious secret-like fields. This is a best-effort filter; production
    code MUST avoid putting secrets into the event dict in the first place.
    """
    sensitive_keys = {"password", "passwd", "secret", "token", "api_key", "private_key"}
    for key in list(event_dict.keys()):
        if key.lower() in sensitive_keys:
            event_dict[key] = "***REDACTED***"
    return event_dict


def configure_logging(level: str | int = "INFO", *, json_logs: bool = False) -> None:
    """Configure stdlib logging and structlog.

    Idempotent - safe to call repeatedly. The ``TERMINALHACK_LOG_LEVEL`` env
    var overrides the ``level`` argument when set.
    """
    global _CONFIGURED
    if _CONFIGURED:
        return

    env_level = os.environ.get("TERMINALHACK_LOG_LEVEL")
    if env_level:
        level = env_level

    if isinstance(level, str):
        level = level.upper()
        numeric_level = logging.getLevelName(level)
        if not isinstance(numeric_level, int):
            numeric_level = logging.INFO
    else:
        numeric_level = level

    shared_processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        _redact_processor,
    ]

    if json_logs:
        renderer: Any = structlog.processors.JSONRenderer()
    else:
        renderer = structlog.dev.ConsoleRenderer(colors=True)

    structlog.configure(
        processors=[*shared_processors, renderer],
        wrapper_class=structlog.make_filtering_bound_logger(numeric_level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
        cache_logger_on_first_use=True,
    )

    # Tame noisy stdlib loggers so they flow through Rich for nicer formatting.
    handler = RichHandler(
        console=Console(stderr=True),
        show_time=False,
        show_path=False,
        markup=False,
        rich_tracebacks=True,
    )
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(numeric_level)

    # AsyncSSH is chatty at INFO; lift its threshold unless user explicitly opts in.
    logging.getLogger("asyncssh").setLevel(max(numeric_level, logging.WARNING))

    _CONFIGURED = True


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """Return a structlog bound logger. Configure logging on first use."""
    if not _CONFIGURED:
        configure_logging()
    return cast(structlog.stdlib.BoundLogger, structlog.get_logger(name))
