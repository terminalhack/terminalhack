"""Filesystem helpers shared by routes that read on-disk session logs.

The web layer has exactly one trust boundary when reading log files: a
path recorded in the SQLite index must resolve **inside** the configured
:attr:`AppState.sessions_dir`. If we trusted the recorded string blindly,
a tampered DB row (or a stale row that came from a different machine)
could trick the GUI into serving ``/etc/passwd`` or shelling out a
secret keyfile.

Centralising the check here means every reader (Sessions detail, Sessions
raw-log download, Diff, future audit views) goes through the same
predicate. Diverging copies of this logic are exactly the kind of thing
that drifts under maintenance and produces silent path-traversal regressions,
so we keep it in one tiny, well-tested module.

The helper is *intentionally* a pure function over ``AppState`` and a
string — no I/O beyond ``Path.resolve`` — so unit tests can exercise it
without touching the filesystem and integration tests can rely on a
predictable failure mode (``None`` for "rejected").
"""

from __future__ import annotations

from pathlib import Path

from terminalhack.web.state import AppState


def resolve_device_log_path(state: AppState, log_path_value: str) -> Path | None:
    """Return a sandboxed :class:`Path` for a recorded log, or ``None``.

    Parameters
    ----------
    state:
        The per-process :class:`AppState` whose ``sessions_dir`` defines
        the sandbox root.
    log_path_value:
        The raw ``log_path`` column value from the SQLite index. The
        column is a free-form string written by
        :class:`~terminalhack.storage.log_writer.LogStorageSink`; we never
        construct a path from URL data here, only from this stored value.

    Returns
    -------
    Path | None
        The resolved path if (and only if) it lives under
        ``state.sessions_dir``. ``None`` for any rejection — empty input,
        OS errors during resolution (Windows symlink loops are the usual
        culprit), or a path that escapes the sandbox.

    Notes
    -----
    The function deliberately does **not** check whether the file exists.
    Callers that want existence semantics should add ``.is_file()``
    themselves; combining the two would mean a missing-file 404 is
    indistinguishable from a path-traversal rejection, which makes
    debugging configuration mistakes harder than it needs to be.
    """
    if not log_path_value:
        return None
    try:
        candidate = Path(log_path_value).resolve(strict=False)
        sandbox = state.sessions_dir.resolve(strict=False)
    except OSError:
        # ``Path.resolve`` can raise on Windows symlink loops or on
        # paths whose intermediate components disappear mid-call. Treat
        # any of those as "not accessible" — the request never sees a
        # 500 from a tampered storage row.
        return None
    try:
        candidate.relative_to(sandbox)
    except ValueError:
        return None
    return candidate
