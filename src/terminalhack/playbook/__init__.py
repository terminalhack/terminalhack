"""Playbook subsystem: schema, loader, templating, context, and engine.

External callers should import the public surface from this package rather
than reaching into individual submodules, so that internal refactors stay
backwards compatible.
"""

from __future__ import annotations

from .context import (
    CapturedOutput,
    DeviceContext,
    build_initial_context,
    make_synthetic_capture,
)
from .engine import (
    DeviceOutcome,
    PlaybookEngine,
    PlaybookRunOptions,
    PlaybookRunResult,
    run_playbook,
)
from .jinja import make_environment, render_string
from .loader import load_playbook_from_path, load_playbook_from_str
from .models import HandlerModel, OnFailure, PlaybookModel, StepModel

__all__ = [  # noqa: RUF022 - grouped by subsystem for readability
    # models
    "PlaybookModel",
    "StepModel",
    "HandlerModel",
    "OnFailure",
    # loader
    "load_playbook_from_path",
    "load_playbook_from_str",
    # templating
    "make_environment",
    "render_string",
    # per-device context
    "CapturedOutput",
    "DeviceContext",
    "build_initial_context",
    "make_synthetic_capture",
    # engine
    "PlaybookEngine",
    "PlaybookRunOptions",
    "PlaybookRunResult",
    "DeviceOutcome",
    "run_playbook",
]
