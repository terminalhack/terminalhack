"""FastAPI dependency providers for the web GUI.

Centralising these in one module keeps the route files free of the
"dig into ``request.app.state``" boilerplate and makes them trivial to
override in tests via :meth:`fastapi.FastAPI.dependency_overrides`.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

from fastapi import Depends, Request

from terminalhack.storage import SessionIndex
from terminalhack.web.auth import verify_request
from terminalhack.web.state import AppState

if TYPE_CHECKING:
    # Imported under TYPE_CHECKING to avoid pulling the runs module
    # (and through it, asyncio + the SSH stack) on the cheap CLI path
    # that just imports `terminalhack.web.deps` for type hints.
    from terminalhack.web.runs import RunRegistry


def get_state(request: Request) -> AppState:
    """Return the per-process :class:`AppState` attached to the FastAPI app."""
    state = getattr(request.app.state, "terminalhack", None)
    if state is None:
        # Should never happen in production: ``create_app`` always installs
        # the state during construction. We surface a clear error rather
        # than a cryptic AttributeError to make programmer mistakes obvious.
        raise RuntimeError("terminalhack web app initialized without AppState")
    assert isinstance(state, AppState)
    return state


def require_auth(
    request: Request,
    state: AppState = Depends(get_state),
) -> AppState:
    """Enforce the auth policy and return the state for downstream use.

    Combining auth with state-injection in a single dependency means
    routes that need both can declare just one parameter, which keeps
    the signatures readable.
    """
    verify_request(request, state)
    return state


def get_run_registry(request: Request) -> RunRegistry:
    """Return the per-process :class:`RunRegistry` attached during lifespan.

    The registry tracks live execution sessions so the POST /run/start,
    GET /run/{sid}, and WS /ws/run/{sid} routes can rendezvous on a
    shared id without leaking state through globals. We keep it on
    ``app.state`` (separate from :class:`AppState`, which is the
    *immutable read-only* configuration) so tests that need to swap
    the registry out — e.g. to inject a pre-populated session for
    rendering — can do so by overriding this dependency.
    """
    # Local import keeps the cheap "type hints only" import path of this
    # module from pulling in asyncio + the SSH stack via ``runs``. The
    # ``isinstance`` narrows the ``Any`` from ``getattr`` so mypy is
    # happy with the declared return type.
    from terminalhack.web.runs import RunRegistry as _RunRegistry

    registry = getattr(request.app.state, "terminalhack_runs", None)
    if registry is None:
        # Same defensive posture as ``get_state``: a clear error here
        # is much easier to debug than an AttributeError deeper in the
        # route handler.
        raise RuntimeError(
            "terminalhack web app initialized without RunRegistry; "
            "did the lifespan handler run?"
        )
    assert isinstance(registry, _RunRegistry)
    return registry


def get_session_index(state: AppState = Depends(require_auth)) -> Iterator[SessionIndex]:
    """Open a short-lived :class:`SessionIndex` per request.

    The index is backed by a SQLite database file. We open and close it
    on every request rather than reusing a single long-lived handle
    because:

    * SQLite plays much better with WAL when each consumer has its own
      connection (no cross-thread sharing surprises);
    * the index is only consulted on read paths, where the open cost is
      negligible compared to the rest of the request;
    * tests can swap in a temporary path per case without wrestling with
      shared state.

    The handle is closed automatically by FastAPI's dependency cleanup,
    but we still wrap it in ``try/finally`` for symmetry with future
    write-side dependencies that might raise mid-request.
    """
    index = SessionIndex(path=state.index_db_path)
    try:
        yield index
    finally:
        index.close()
