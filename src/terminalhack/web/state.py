"""Shared application state for the web GUI.

Everything that needs to outlive a single request lives here so the
:class:`fastapi.FastAPI` instance only has one source of truth for the
inventory, the storage paths, and the auth token.

The state is built once by :func:`terminalhack.web.app.create_app` and stashed
on ``app.state.terminalhack`` (FastAPI's official extension point), then
reached from individual handlers via :func:`terminalhack.web.deps.get_state`.

Design notes
------------
* The state object is intentionally **immutable**: every field is a frozen
  dataclass attribute and there is no setter. The inventory editor refreshes
  state by replacing the whole object on ``app.state.terminalhack`` after a
  validated file write, rather than mutating fields in place.
* SSH/keyring backed objects (``ConnectionPool``, ``CredentialResolver``)
  are deliberately **not** built here. They will be created lazily by the
  Phase 2 execution routes from inside the FastAPI lifespan, which gives us
  a clean place to ``await pool.aclose()`` on shutdown without coupling the
  read-only GUI to network state.
* The ``token`` field stores the raw bearer token (no hashing). The threat
  model is "operator running this binary on their workstation"; constant-time
  comparison via :func:`hmac.compare_digest` happens in the auth dependency
  to deflect timing oracles, but persistence-level secrecy is out of scope.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from terminalhack.guardrails.builtins import builtin_registry
from terminalhack.guardrails.policy import GuardrailRegistry
from terminalhack.inventory import Inventory


@dataclass(slots=True, frozen=True)
class AppState:
    """Read-only configuration handed to every request handler.

    Attributes
    ----------
    inventory
        The fully resolved :class:`Inventory` loaded from disk at startup or
        refreshed by the inventory editor after a validated save. We
        deliberately do not auto-watch the file because half-edited YAML
        during a manual save would be a confusing cause of "ghost" run
        failures.
    inventory_path
        The on-disk path the inventory was loaded from. Surfaced in the UI
        header so operators always know which file they are looking at.
    sessions_dir
        Root of the per-session log file tree. Resolved once at startup so
        all paths shown in the GUI stay stable even if the operator changes
        ``$XDG_DATA_HOME`` mid-session.
    index_db_path
        Path to the SQLite session index. The handlers open short-lived
        :class:`SessionIndex` instances per request to keep connection
        management simple (SQLite handles per-process locking via WAL).
    token
        Optional bearer token enforced by the auth dependency. ``None``
        means "no auth required" — only ever set on a loopback bind, and
        the CLI subcommand refuses ``None`` when binding to a non-loopback
        interface.
    bind_host
        The host the server is bound to. Stored only for diagnostics
        (printed on startup, surfaced in the footer); routing decisions
        never branch on this field.
    bind_port
        Same intent as ``bind_host``: diagnostics only.
    guardrail_registry
        The :class:`GuardrailRegistry` consulted by the ``/guardrails``
        page (and, in Phase 2, by the streaming exec routes before each
        command runs). Defaults to the built-in registry so the field is
        opt-in for callers that want to layer extension files in: the CLI
        ``web`` subcommand swaps in a merged registry when
        ``--guardrails-file`` is supplied. Tests that don't care about
        guardrails can omit the field entirely and still get a realistic
        rule set.
    """

    inventory: Inventory
    inventory_path: Path
    sessions_dir: Path
    index_db_path: Path
    token: str | None
    bind_host: str
    bind_port: int
    # The default factory means every test/CLI path that constructed
    # ``AppState`` before this field existed keeps working unchanged —
    # they pick up the built-in registry transparently. We use a factory
    # (not a singleton) so a long-lived process that re-creates the app
    # never accidentally shares mutable state across runs (the registry
    # itself is immutable, but the principle keeps future fields safe).
    guardrail_registry: GuardrailRegistry = field(default_factory=builtin_registry)

    @property
    def auth_required(self) -> bool:
        """Convenience predicate: whether requests must carry the token."""
        return self.token is not None
