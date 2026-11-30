"""Session history routes — list, detail, rerun, and raw device-log retrieval.

Three URLs ship today, each speaking both HTML and JSON via content
negotiation (the shared :func:`respond` helper) where it makes sense:

* ``GET  /sessions``                                   — paginated list.
* ``POST /sessions/{session_id}/rerun``                — repeat a prior run.
* ``GET  /sessions/{session_id}``                      — detail page.
* ``GET  /sessions/{session_id}/devices/{device}/log`` — raw log file.

Design notes
------------
* The route layer is *purely* a view onto the :class:`SessionIndex`
  (SQLite) and the on-disk :class:`LogStorageSink` log files. It never
  mutates either store, so the handlers can be sync, no locks.
* The list and detail JSON shapes reuse the helpers in
  :mod:`._session_view` so the Home dashboard, the Sessions page, and
  any future "recent sessions" widget speak exactly the same dialect.
* The log endpoint is the only place where we serve **untrusted bytes
  from disk** to the browser, so it carries an explicit path-traversal
  guard: we ignore the ``log_path`` column whenever it resolves outside
  :attr:`AppState.sessions_dir`. The stored path is *only* used as a
  pointer to a file we already verified belongs to this session — the
  file content itself is safe (ANSI escapes are stripped at write time
  by :class:`LogStorageSink`) so we hand it back as ``text/plain``.
* Pagination is intentionally simple — a single ``limit`` query
  parameter, capped server-side. No offset, no cursor: today's index is
  ordered by ``started_at DESC`` and the table is short enough that
  client-side filtering is the right UX. We can revisit if/when an
  operator's history grows past a few thousand sessions.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response

from terminalhack.errors import InventoryError, TerminalhackError
from terminalhack.storage import SessionIndex
from terminalhack.web.deps import get_run_registry, get_session_index, require_auth
from terminalhack.web.routes._helpers import respond, wants_json
from terminalhack.web.routes._logs import resolve_device_log_path
from terminalhack.web.routes._session_view import (
    enrich_sessions,
    session_status,
    shorten_id,
)
from terminalhack.web.routes.run import DEFAULT_CONCURRENCY
from terminalhack.web.runs import RunRegistry, start_run
from terminalhack.web.state import AppState

router = APIRouter(tags=["sessions"])


# ---------------------------------------------------------------------------
# Public knobs
# ---------------------------------------------------------------------------

# Default page size for the Sessions list. Picked to comfortably fit one
# screen on a 1080p monitor without scrolling the table off the page.
DEFAULT_LIST_LIMIT = 100

# Hard cap on the ``?limit=`` query parameter. Larger requests degrade
# the SQLite query (it scans the index without bound) and produce HTML
# that locks the browser up; in practice operators never need more.
MAX_LIST_LIMIT = 500

# How many lines of each device's log we embed inline on the detail
# page. Enough to spot the tail of a typical run, small enough that a
# pathological 1 GB log doesn't kill the page render.
DETAIL_LOG_PREVIEW_LINES = 200

# Default ``?tail=`` for the raw-log endpoint when callers do not pass
# one. ``None`` means "return the entire file"; the negotiation in
# :func:`session_device_log` interprets a request without ``tail`` as
# "give me the lot" rather than silently truncating.
DEFAULT_LOG_TAIL: int | None = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _enrich_devices(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Decorate device rows with a derived ``status`` for table rendering.

    The index stores ``success`` as ``None`` while a device is still in
    flight; we project that into the same vocabulary the session-status
    pill uses (``running`` / ``success`` / ``failed``) so the templates
    can keep one CSS taxonomy across every table.
    """
    enriched: list[dict[str, Any]] = []
    for row in rows:
        success = row.get("success")
        if success is None:
            status = "running"
        elif bool(success):
            status = "success"
        else:
            status = "failed"
        enriched.append(
            {
                "device": row.get("device", ""),
                "success": success,
                "status": status,
                "error": row.get("error") or "",
                "log_path": row.get("log_path", ""),
            }
        )
    return enriched


def _enrich_session_detail(row: dict[str, Any]) -> dict[str, Any]:
    """Build the ``session`` dict the detail page renders against.

    Includes both the raw fields the JSON callers want and the derived
    fields the HTML template uses, so the same payload satisfies both
    representations without server-side branching.
    """
    sid = row.get("id", "")
    return {
        "id": sid,
        "id_short": shorten_id(sid, started_at=row.get("started_at")),
        "label": row.get("label", "") or "(unlabelled)",
        "started_at": row.get("started_at"),
        "ended_at": row.get("ended_at"),
        "duration_sec": float(row.get("duration_sec") or 0.0),
        "success_count": int(row.get("success_count") or 0),
        "failed_count": int(row.get("failed_count") or 0),
        "devices": list(row.get("devices") or []),
        "commands": list(row.get("commands") or []),
        "status": session_status(row),
    }


def _read_log_lines(path: Path, *, tail: int | None) -> tuple[list[str], int]:
    """Return ``(lines_to_show, total_lines)`` from ``path``.

    The implementation reads the whole file because logs are bounded by
    SSH session length in practice (usually well under a few MB) and
    the simpler code is easier to audit. If we ever ship sessions in
    the GB range we can swap this for a seek-based tail without
    changing the caller contract.

    ``tail`` semantics:

    * ``None``                  — return everything.
    * ``0``                     — return nothing (explicitly empty).
    * ``0 < tail < total``      — return the last ``tail`` lines.
    * ``tail >= total``         — return everything (no slicing needed).

    The ``tail == 0`` branch is split out from the general case because
    Python's ``lines[-0:]`` is identical to ``lines[0:]`` (i.e., the
    *entire* list) — a subtle gotcha that would silently turn a "give
    me the structure but skip the body" request into a full dump.

    Decoding errors are *not* fatal — captured terminal output can
    contain stray bytes from devices that print garbage, and the
    operator wants to see that garbage rather than a 500.
    """
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    total = len(lines)
    if tail is None:
        return lines, total
    if tail == 0:
        return [], total
    if tail < total:
        lines = lines[-tail:]
    return lines, total


def _is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request", "").lower() == "true"


def _redirect_to(request: Request, target: str) -> Response:
    """Issue an HX-Redirect for HTMX, 303 See Other for plain forms."""
    if _is_htmx(request):
        return Response(
            status_code=status.HTTP_200_OK,
            headers={"HX-Redirect": target},
        )
    return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)


def _rerun_selector(devices: list[Any]) -> str:
    """Convert a persisted device-name list back into the selector DSL."""
    return ",".join(str(device).strip() for device in devices if str(device).strip())


def _rerun_commands(commands: list[Any]) -> tuple[str, ...]:
    """Return non-blank historical commands in their original order."""
    return tuple(str(command).strip() for command in commands if str(command).strip())


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get("/sessions", response_class=Response)
async def sessions_index(
    request: Request,
    state: AppState = Depends(require_auth),
    index: SessionIndex = Depends(get_session_index),
    limit: int = Query(
        DEFAULT_LIST_LIMIT,
        ge=1,
        le=MAX_LIST_LIMIT,
        description="Maximum number of sessions to return (most recent first).",
    ),
) -> Response:
    """Render the sessions list (HTML or JSON via content negotiation).

    The list is always sorted ``started_at DESC`` by the index, so the
    first row is the newest session. We hand the rows through
    :func:`enrich_sessions` so the JSON payload and the HTML table
    share the same field names.
    """
    rows = index.list_sessions(limit=limit)
    sessions = enrich_sessions(rows)
    payload = {
        "limit": limit,
        "total": len(sessions),
        "items": sessions,
    }
    return respond(
        request,
        template="sessions.html",
        nav="sessions",
        title="Sessions",
        html_context={
            "sessions": sessions,
            "limit": limit,
            "total": len(sessions),
            # Surface the cap so the template can hint that older
            # sessions exist when the list is full.
            "max_limit": MAX_LIST_LIMIT,
        },
        json_payload={"sessions": payload},
    )


@router.post("/sessions/{session_id}/rerun")
async def session_rerun(
    request: Request,
    session_id: str,
    state: AppState = Depends(require_auth),
    index: SessionIndex = Depends(get_session_index),
    registry: RunRegistry = Depends(get_run_registry),
) -> Response:
    """Start a new run using a historical session's devices and commands."""
    raw = index.get_session(session_id)
    if raw is None:
        raise HTTPException(
            status_code=404,
            detail=f"unknown session {session_id!r}",
        )

    selector = _rerun_selector(list(raw.get("devices") or []))
    commands = _rerun_commands(list(raw.get("commands") or []))
    if not selector:
        raise HTTPException(
            status_code=400,
            detail=f"session {session_id!r} has no devices to rerun",
        )
    if not commands:
        raise HTTPException(
            status_code=400,
            detail=f"session {session_id!r} has no commands to rerun",
        )

    try:
        session = await start_run(
            state,
            registry,
            selector=selector,
            commands=commands,
            label=str(raw.get("label") or ""),
            stop_on_error=False,
            max_concurrency=DEFAULT_CONCURRENCY,
        )
    except InventoryError as exc:
        raise HTTPException(status_code=400, detail=f"selector error: {exc}") from exc
    except TerminalhackError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    target = f"/run/{session.session_id}"
    if wants_json(request):
        return JSONResponse(
            {
                "session_id": session.session_id,
                "redirect": target,
                "rerun_of": session_id,
            },
            status_code=status.HTTP_201_CREATED,
        )
    return _redirect_to(request, target)


@router.get("/sessions/{session_id}", response_class=Response)
async def session_detail(
    request: Request,
    session_id: str,
    state: AppState = Depends(require_auth),
    index: SessionIndex = Depends(get_session_index),
) -> Response:
    """Render the per-session detail (header, devices, commands, log preview).

    A 404 is raised through FastAPI's standard exception so the central
    handler in :mod:`terminalhack.web.app` decides whether to render
    the HTML error page or a JSON body, keeping the response shape
    consistent with the rest of the site.
    """
    raw = index.get_session(session_id)
    if raw is None:
        raise HTTPException(
            status_code=404,
            detail=f"unknown session {session_id!r}",
        )

    session = _enrich_session_detail(raw)
    devices = _enrich_devices(index.list_devices(session_id))

    # Build inline log previews. We resolve each device's log path
    # through the sandbox so a tampered DB row can't bleed file content
    # from outside ``sessions_dir`` into the page.
    previews: list[dict[str, Any]] = []
    for dev in devices:
        path = resolve_device_log_path(state, dev["log_path"])
        if path is None or not path.is_file():
            previews.append(
                {
                    "device": dev["device"],
                    "available": False,
                    "total_lines": 0,
                    "preview_lines": 0,
                    "content": "",
                }
            )
            continue
        try:
            lines, total = _read_log_lines(path, tail=DETAIL_LOG_PREVIEW_LINES)
        except OSError:
            # File disappeared between resolve and open (rare, but the
            # log writer rotates lazily). Surface as "no preview" rather
            # than 500.
            previews.append(
                {
                    "device": dev["device"],
                    "available": False,
                    "total_lines": 0,
                    "preview_lines": 0,
                    "content": "",
                }
            )
            continue
        previews.append(
            {
                "device": dev["device"],
                "available": True,
                "total_lines": total,
                "preview_lines": len(lines),
                "content": "".join(lines),
            }
        )

    json_payload = {
        "session": session,
        "devices": devices,
        "commands": session["commands"],
    }

    return respond(
        request,
        template="session_detail.html",
        nav="sessions",
        title=f"Session · {session['id_short'] or session['id']}",
        html_context={
            "session": session,
            "devices": devices,
            "commands": session["commands"],
            "previews": previews,
            "preview_lines": DETAIL_LOG_PREVIEW_LINES,
        },
        json_payload=json_payload,
    )


@router.get("/sessions/{session_id}/devices/{device}/log")
async def session_device_log(
    request: Request,
    session_id: str,
    device: str,
    state: AppState = Depends(require_auth),
    index: SessionIndex = Depends(get_session_index),
    tail: int | None = Query(
        DEFAULT_LOG_TAIL,
        ge=0,
        description=(
            "If set, return only the last N lines (0 returns nothing). "
            "Omit to retrieve the full log."
        ),
    ),
) -> Response:
    """Return the raw text of a device log (or its tail).

    The default ``Content-Type`` is ``text/plain; charset=utf-8`` —
    the most useful representation for a log file. Callers that ask
    for ``application/json`` receive a structured payload instead, so
    automation can grab metadata (line counts, path) alongside the
    body without parsing headers.

    Path-traversal: the ``device`` URL parameter is matched against
    rows actually present in the index; we never construct a path
    from the URL directly. The stored ``log_path`` is then re-checked
    against :attr:`AppState.sessions_dir` before we open it.
    """
    # Cheap existence checks first — bail before opening files.
    if index.get_session(session_id) is None:
        raise HTTPException(
            status_code=404,
            detail=f"unknown session {session_id!r}",
        )

    devices = index.list_devices(session_id)
    target = next((d for d in devices if d.get("device") == device), None)
    if target is None:
        raise HTTPException(
            status_code=404,
            detail=f"unknown device {device!r} in session {session_id!r}",
        )

    log_path = resolve_device_log_path(state, target.get("log_path", ""))
    if log_path is None or not log_path.is_file():
        raise HTTPException(
            status_code=404,
            detail=f"log file for {device!r} is not available",
        )

    try:
        lines, total = _read_log_lines(log_path, tail=tail)
    except OSError as exc:
        raise HTTPException(
            status_code=404,
            detail=f"log file for {device!r} could not be read: {exc}",
        ) from exc

    content = "".join(lines)

    # The log endpoint is the one place we deliberately *don't* go
    # through ``respond``: the HTML branch would mean rendering the
    # whole sidebar around a ``<pre>`` tag of a megabyte of output,
    # which is the wrong UX for a "raw log" URL. Plain text by default
    # is what ``curl`` and `tail`-piping users expect; JSON is offered
    # for callers that want metadata alongside the body.
    if wants_json(request):
        return JSONResponse(
            {
                "session_id": session_id,
                "device": device,
                "log_path": str(log_path),
                "total_lines": total,
                "returned_lines": len(lines),
                "tail": tail,
                "content": content,
            }
        )
    return PlainTextResponse(
        content,
        media_type="text/plain; charset=utf-8",
    )


@router.post("/sessions/{session_id}/delete", response_class=Response)
async def sessions_delete(
    request: Request,
    session_id: str,
    state: AppState = Depends(require_auth),
    index: SessionIndex = Depends(get_session_index),
) -> Response:
    """Delete a session's database record and its disk log files."""
    devices = index.list_devices(session_id)
    
    # 1. ディスク上のログディレクトリを削除
    for dev in devices:
        log_path_value = dev.get("log_path")
        if not log_path_value:
            continue
        path = resolve_device_log_path(state, log_path_value)
        if path:
            parent = path.parent
            try:
                sandbox = state.sessions_dir.resolve(strict=False)
                resolved_parent = parent.resolve(strict=False)
                if resolved_parent != sandbox and resolved_parent.is_relative_to(sandbox):
                    shutil.rmtree(resolved_parent, ignore_errors=True)
                    break
            except Exception:
                pass

    # 2. SQLite データベースから削除
    index.delete_session(session_id)

    # 3. HTMXからのリクエストの場合はリダイレクトヘッダーを付与、そうでなければ通常リダイレクト
    if "hx-request" in request.headers:
        return Response(headers={"HX-Redirect": "/sessions"})
    return RedirectResponse("/sessions", status_code=303)
