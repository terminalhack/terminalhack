"""Local web GUI for terminalhack.

The web layer is a thin presentation surface over the existing
:mod:`terminalhack` engines (no business logic of its own):

* read-only views (:mod:`terminalhack.web.routes.inventory`,
  :mod:`terminalhack.web.routes.sessions`, :mod:`terminalhack.web.routes.diff`)
  reuse the inventory loader and the SQLite session index directly;
* the live execution and playbook surfaces (added in subsequent phases) plug
  a :class:`WebSocketSink` into the existing
  :class:`terminalhack.exec.engine.run_plan` / :class:`terminalhack.playbook.run_playbook`
  call paths so the web layer never touches SSH bytes itself.

This module only exports the FastAPI app factory and the AppState dataclass —
HTTP plumbing should not bleed into the rest of the codebase.
"""

from __future__ import annotations

from terminalhack.web.app import create_app
from terminalhack.web.state import AppState

__all__ = ["AppState", "create_app"]
