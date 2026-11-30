"""Live execution routes — the Run page and its WebSocket stream.

Five URLs ship together:

* ``GET  /run``                  — launch form + recent-runs panel.
* ``POST /run/start``            — validate inputs, kick off the engine,
                                    redirect to the live page.
* ``GET  /run/{sid}``            — live execution view (xterm.js grid).
* ``POST /run/{sid}/cancel``     — operator-initiated cancellation.
* ``WS   /ws/run/{sid}``         — JSON event stream for the live view.

Design notes
------------
* The Run page is the only mutating view in Phase 2 — it spawns work
  that touches the network. We funnel every HTML mutation back through
  the ``GET /run/{sid}`` page so the post-redirect-get pattern works
  with both HTMX and plain ``<form>`` submissions, and the live view
  is the single source of truth for in-flight state.
* The form takes a single **selector** string (the same DSL the CLI
  uses) plus a textarea of commands, deliberately. A device picker
  control would either need a tree widget (overkill for a CLI-shaped
  product) or duplicate the inventory page. The selector keeps the
  CLI/TUI/web vocabulary identical so muscle memory transfers.
* Validation errors re-render the form **in place** with the typed
  values echoed back (HTML/HTMX) or as a JSON 400 (scripted callers).
  The status code stays at 200 for HTML/HTMX so HTMX's default
  ``hx-swap`` fires; same convention as the Credentials page.
* The WebSocket route deliberately does **not** use the
  ``require_auth`` HTTP dependency: WebSockets in FastAPI/Starlette
  cannot raise ``HTTPException`` cleanly during the handshake. We use
  the dedicated :func:`verify_ws_auth` helper which closes the socket
  with ``1008`` on failure — the browser surfaces this as a "connection
  closed" error which our client JS handles by redirecting to login.
* Cancellation is its own POST route rather than a query parameter on
  the live page so a misclicked refresh can't accidentally cancel a
  long-running job. The form on the live page uses ``hx-confirm`` and
  a native ``confirm()`` fallback for the JS-disabled case, mirroring
  the Credentials delete-button pattern.
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import datetime
from typing import Any, Protocol

from fastapi import (
    APIRouter,
    Depends,
    Form,
    HTTPException,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import JSONResponse, RedirectResponse, Response

from terminalhack.errors import InventoryError, TerminalhackError
from terminalhack.utils.logging import get_logger
from terminalhack.web.auth import verify_ws_auth
from terminalhack.web.deps import get_run_registry, require_auth
from terminalhack.web.routes._helpers import respond, wants_json
from terminalhack.web.runs import (
    RunRegistry,
    RunSession,
    start_run,
    stream_session,
)
from terminalhack.web.state import AppState

router = APIRouter(tags=["run"])

_log = get_logger(__name__)


class _JsonWebSocket(Protocol):
    """Minimal WebSocket send surface needed by the heartbeat helper."""

    async def send_json(self, data: Any) -> None: ...


# ---------------------------------------------------------------------------
# Form bounds
# ---------------------------------------------------------------------------

# Hard caps enforced server-side. Each limit is generous enough for any
# realistic operator workflow but tight enough to make a runaway paste
# produce a friendly 400 instead of a 502 from the platform.

#: Maximum length of the selector string. The DSL is short by design
#: (a few names or a couple of group references); 4 KiB is well above
#: anything an operator will ever type and well below the form-body cap.
SELECTOR_MAX_LEN = 4096

#: Maximum length of any single command. Vendor CLIs cap shell input
#: well below this (typically ~512 chars), but we leave headroom for
#: configuration snippets pasted as a single line.
COMMAND_MAX_LEN = 8192

#: Maximum number of commands per run. A typical batch is 1-10; we
#: accept up to 200 so a multi-stage configuration push fits without
#: needing the playbook engine, but stop well short of "I dumped my
#: history file in".
MAX_COMMANDS_PER_RUN = 200

#: Maximum length of the operator-supplied label (free text used only
#: for display + audit trail).
LABEL_MAX_LEN = 256

#: Concurrency clamp. Mirrors the engine's own clamp so the form
#: validates *before* the engine refuses; values outside [1, 64] are
#: snapped into range with no error so a slider that overshoots is
#: silently corrected.
MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 64
DEFAULT_CONCURRENCY = 8

#: Maximum number of recent runs surfaced on the launch form. The
#: registry is process-local and bounded by what operators have run
#: since the last restart, so this is a UI cap rather than a memory
#: bound.
RECENT_RUNS_LIMIT = 10

#: How long ``POST /run/{sid}/cancel`` waits for the engine task to
#: drain after raising ``CancelledError``. We need *some* bound so a
#: stuck cleanup can't lock the request handler indefinitely; 5
#: seconds is enough for the broker queues + log writer to flush
#: under any normal load. Cancellations that exceed it still happen
#: (the task keeps running) — we just stop blocking the HTTP request.
CANCEL_WAIT_TIMEOUT_SECONDS = 5.0

#: App-level heartbeat interval for the live WebSocket stream. Browser
#: WebSockets cannot originate protocol ping frames, so we send a small JSON
#: heartbeat during idle periods. The client treats any valid frame as proof
#: the stream is alive and resets its stale-socket watchdog.
WS_HEARTBEAT_INTERVAL_SECONDS = 15.0


# ---------------------------------------------------------------------------
# Form helpers
# ---------------------------------------------------------------------------


def _split_commands(raw: str) -> tuple[list[str], str | None]:
    """Split a textarea body into individual commands.

    Splits on newlines, drops blank lines, and trims trailing
    whitespace. Comment lines (``#`` prefix) are skipped so an
    operator can annotate a command list inline. Returns
    ``(commands, error_or_None)``; the error is the first violation
    of an individual-command bound.
    """
    commands: list[str] = []
    for raw_line in raw.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue
        if line.lstrip().startswith("#"):
            continue
        if len(line) > COMMAND_MAX_LEN:
            return commands, (
                f"command on line {len(commands) + 1} is too long "
                f"({len(line)} > {COMMAND_MAX_LEN})"
            )
        commands.append(line)
    if not commands:
        return commands, "at least one command is required"
    if len(commands) > MAX_COMMANDS_PER_RUN:
        return commands, (
            f"too many commands ({len(commands)} > {MAX_COMMANDS_PER_RUN}); "
            "split this into multiple runs or use a playbook"
        )
    return commands, None


def _clamp_concurrency(value: int) -> int:
    """Snap ``value`` into ``[MIN_CONCURRENCY, MAX_CONCURRENCY]``."""
    if value < MIN_CONCURRENCY:
        return MIN_CONCURRENCY
    if value > MAX_CONCURRENCY:
        return MAX_CONCURRENCY
    return value


def _validate_form(
    selector: str,
    commands_raw: str,
    label: str,
    concurrency: int,
) -> tuple[dict[str, Any], str | None]:
    """Validate every form field up-front.

    Returns ``(cleaned_values, first_error_or_None)``. ``cleaned_values``
    is always populated so an error response can echo the operator's
    inputs back into the form unchanged.
    """
    cleaned: dict[str, Any] = {
        "selector": selector.strip(),
        "commands_raw": commands_raw,
        "commands": [],
        "label": label.strip()[:LABEL_MAX_LEN],
        "concurrency": _clamp_concurrency(concurrency),
        "stop_on_error": False,  # populated by caller; kept here for echo
    }

    if not cleaned["selector"]:
        return cleaned, "selector is required"
    if len(cleaned["selector"]) > SELECTOR_MAX_LEN:
        return cleaned, (
            f"selector too long ({len(cleaned['selector'])} > "
            f"{SELECTOR_MAX_LEN})"
        )

    commands, err = _split_commands(commands_raw)
    cleaned["commands"] = commands
    if err is not None:
        return cleaned, err

    return cleaned, None


# ---------------------------------------------------------------------------
# Inventory + session projections
# ---------------------------------------------------------------------------

#: Cap on the device-name preview baked into the launch form. Device
#: lists can run to thousands; the form is not a substitute for the
#: inventory page so we surface only the first few names plus
#: counts/groups/tags.
_DEVICE_PREVIEW_CAP = 20


def _inventory_snapshot(state: AppState) -> dict[str, Any]:
    """Compact inventory description for the launch form sidebar.

    The form lets operators target devices by name, group, or tag.
    We surface every identifier here so the right-hand panel can
    show:

    * total device / group / tag counts,
    * the full list of group + tag names (what the operator can type
      after ``g:`` / ``t:`` prefixes),
    * the first ~20 device names (cap: see ``_DEVICE_PREVIEW_CAP``).

    Building this once on render keeps the page snappy even on big
    inventories — JSON callers receive the same projection so a curl
    consumer can introspect what's available before constructing a
    selector programmatically.
    """
    inv = state.inventory
    tags: set[str] = set()
    for d in inv.devices:
        tags.update(d.tags)
    sorted_tags = sorted(tags)
    sorted_groups = sorted(g.name for g in inv.groups)
    device_names = [d.name for d in inv.devices]
    return {
        "device_count": len(inv.devices),
        "group_count": len(inv.groups),
        "tag_count": len(sorted_tags),
        "groups": sorted_groups,
        "tags": sorted_tags,
        "device_preview": device_names[:_DEVICE_PREVIEW_CAP],
        "device_preview_truncated": len(device_names) > _DEVICE_PREVIEW_CAP,
        "inventory_path": str(state.inventory_path),
    }


def _summarize_session(session: RunSession) -> dict[str, Any]:
    """JSON-friendly projection of a :class:`RunSession`.

    Used both by the live page (for the initial hydration block before
    the WebSocket attaches) and by the recent-runs panel on the form.
    The status string is a summary across the whole batch — per-device
    detail lives in the streamed events.

    Note on counts: :class:`~terminalhack.exec.engine.ExecutionResult`
    reports the *device* lists (``success_devices`` / ``failed_devices``)
    rather than pre-aggregated counters, so we derive ``success_count``
    and ``failed_count`` here. Surfacing the integers in the JSON keeps
    the payload stable for the UI even if the engine ever stops shipping
    the lists in the result.
    """
    result = session.result
    if session.is_running:
        run_status = "running"
    elif session.error == "cancelled":
        run_status = "cancelled"
    elif session.error is not None:
        run_status = "failed"
    elif result is not None and result.failed_devices:
        run_status = "partial"
    else:
        run_status = "success"
    return {
        "session_id": session.session_id,
        "label": session.label,
        "devices": list(session.devices),
        "commands": list(session.commands),
        "started_wall": session.started_wall,
        "started_wall_str": datetime.fromtimestamp(session.started_wall).strftime("%m-%d %H:%M") if session.started_wall else "",
        "is_running": session.is_running,
        "status": run_status,
        "error": session.error,
        "result": (
            None
            if result is None
            else {
                "success_count": len(result.success_devices),
                "failed_count": len(result.failed_devices),
                "success_devices": list(result.success_devices),
                "failed_devices": list(result.failed_devices),
                "duration_seconds": result.duration_seconds,
            }
        ),
    }


async def _recent_runs(registry: RunRegistry, *, limit: int) -> list[dict[str, Any]]:
    """Newest-first projection of in-memory runs for the form sidebar."""
    sessions = await registry.list()
    sessions.sort(key=lambda s: s.started_wall, reverse=True)
    return [_summarize_session(s) for s in sessions[:limit]]


def _default_form() -> dict[str, Any]:
    """Empty form pre-fill used on the initial GET."""
    return {
        "selector": "",
        "commands_raw": "",
        "commands": [],
        "label": "",
        "concurrency": DEFAULT_CONCURRENCY,
        "stop_on_error": False,
    }


# ---------------------------------------------------------------------------
# Render helpers
# ---------------------------------------------------------------------------


async def _render_index(
    request: Request,
    state: AppState,
    registry: RunRegistry,
    *,
    form: dict[str, Any] | None = None,
    flash: dict[str, str] | None = None,
    status_code: int = 200,
) -> Response:
    """Render the launch form (HTML or JSON).

    Async because the recent-runs list is read from the asyncio-aware
    registry. ``form`` and ``flash`` let the POST error path echo the
    operator's inputs back into the page in place — same pattern as
    the Credentials route.
    """
    inventory = _inventory_snapshot(state)
    payload_form = form or _default_form()
    recent = await _recent_runs(registry, limit=RECENT_RUNS_LIMIT)
    return respond(
        request,
        template="run.html",
        nav="run",
        title="Run",
        html_context={
            "inventory": inventory,
            "form": payload_form,
            "flash": flash,
            "recent": recent,
            "concurrency_min": MIN_CONCURRENCY,
            "concurrency_max": MAX_CONCURRENCY,
            "concurrency_default": DEFAULT_CONCURRENCY,
            "command_max_len": COMMAND_MAX_LEN,
            "max_commands": MAX_COMMANDS_PER_RUN,
            "label_max_len": LABEL_MAX_LEN,
        },
        json_payload={
            "inventory": inventory,
            "form": payload_form,
            "recent": recent,
            "concurrency": {
                "min": MIN_CONCURRENCY,
                "max": MAX_CONCURRENCY,
                "default": DEFAULT_CONCURRENCY,
            },
        },
        status_code=status_code,
    )


async def _render_error(
    request: Request,
    state: AppState,
    registry: RunRegistry,
    form: dict[str, Any],
    detail: str,
    *,
    json_status: int,
) -> Response:
    """Render a validation/launch failure response.

    HTML/HTMX callers get the form re-rendered with the typed values
    echoed and a red flash; JSON callers get a structured error with
    the supplied status. Mirrors the credentials route's error pattern
    down to the 200-for-HTML choice (HTMX 1.x doesn't swap on 4xx by
    default).
    """
    if wants_json(request):
        return JSONResponse(
            {"error": detail, "form": form},
            status_code=json_status,
        )
    flash = {"level": "err", "message": detail}
    return await _render_index(
        request,
        state,
        registry,
        form=form,
        flash=flash,
        status_code=status.HTTP_200_OK,
    )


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


# ---------------------------------------------------------------------------
# GET /run — launch form
# ---------------------------------------------------------------------------


@router.get("/run", response_class=Response)
async def run_index(
    request: Request,
    state: AppState = Depends(require_auth),
    registry: RunRegistry = Depends(get_run_registry),
) -> Response:
    """Render the launch form (HTML) or its JSON projection.

    HTML callers also receive a small "recent runs" panel so they can
    quickly hop back into a still-running tab. JSON callers get the
    same data without the form pre-fill chrome — useful for ``curl``
    introspection of what selectors are valid in the current
    inventory.
    """
    return await _render_index(request, state, registry)


# ---------------------------------------------------------------------------
# POST /run/start — submit form
# ---------------------------------------------------------------------------


@router.post("/run/start")
async def run_start(
    request: Request,
    # Defaults (``Form("")`` / ``Form(0)``) instead of ``Form(...)`` so
    # the framework lets empty submissions through to our validator,
    # which produces a friendly in-page error rather than a bare 422.
    selector: str = Form(""),
    commands: str = Form(""),
    label: str = Form(""),
    # Checkbox semantics: an unticked HTML checkbox is *omitted* from
    # the form body, so a default of ``""`` reliably means "off". Any
    # truthy string ("on", "true", "1") means "on".
    stop_on_error: str = Form(""),
    max_concurrency: int = Form(DEFAULT_CONCURRENCY),
    state: AppState = Depends(require_auth),
    registry: RunRegistry = Depends(get_run_registry),
) -> Response:
    """Validate the form and start a background execution.

    On success: redirect (HTMX ``HX-Redirect`` or HTTP 303) to the
    live page at ``/run/{sid}``. On failure: re-render the form with
    the operator's inputs echoed back and a red flash banner.
    """
    cleaned, err = _validate_form(selector, commands, label, max_concurrency)
    cleaned["stop_on_error"] = bool(stop_on_error)
    if err is not None:
        return await _render_error(
            request,
            state,
            registry,
            cleaned,
            err,
            json_status=400,
        )

    try:
        session = await start_run(
            state,
            registry,
            selector=cleaned["selector"],
            commands=tuple(cleaned["commands"]),
            label=cleaned["label"],
            stop_on_error=cleaned["stop_on_error"],
            max_concurrency=cleaned["concurrency"],
        )
    except InventoryError as exc:
        # Selector references unknown names/groups/tags. Surface the
        # message verbatim — ``select_devices`` already includes the
        # offending term in the string.
        return await _render_error(
            request,
            state,
            registry,
            cleaned,
            f"selector error: {exc}",
            json_status=400,
        )
    except TerminalhackError as exc:
        # Catches ExecutionPlan validation (empty/blank commands) and
        # any other typed engine error. Generic 400 since the operator
        # can adjust the form.
        return await _render_error(
            request,
            state,
            registry,
            cleaned,
            str(exc),
            json_status=400,
        )

    target = f"/run/{session.session_id}"
    if wants_json(request):
        # Scripted clients want the id directly so they can open the
        # WebSocket without having to follow a redirect.
        return JSONResponse(
            {"session_id": session.session_id, "redirect": target},
            status_code=status.HTTP_201_CREATED,
        )
    return _redirect_to(request, target)


# ---------------------------------------------------------------------------
# GET /run/{sid} — live view
# ---------------------------------------------------------------------------


@router.get("/run/{sid}", response_class=Response)
async def run_live(
    request: Request,
    sid: str,
    state: AppState = Depends(require_auth),
    registry: RunRegistry = Depends(get_run_registry),
) -> Response:
    """Render the per-session live view (xterm.js grid + WS stream).

    A 404 here means the run is unknown to *this process*. The
    persistent record (if any) lives at ``/sessions/{sid}`` — we link
    operators there from the Sessions page so a server restart doesn't
    leave them stranded looking at an empty Run page.

    HTML callers receive the page chrome; JSON callers receive the
    session summary so curl can poll for the final status. The actual
    event stream lives at ``/ws/run/{sid}``.
    """
    session = await registry.get(sid)
    if session is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"unknown run {sid!r}; the live record is process-local — "
                "check /sessions for the persistent log if the server has "
                "been restarted"
            ),
        )

    summary = _summarize_session(session)
    return respond(
        request,
        template="run_live.html",
        nav="run",
        title=f"Run · {session.label or sid[:8]}",
        html_context={
            "session": summary,
            "session_id": sid,
            # The live page builds one xterm grid cell per device; the
            # template iterates ``devices`` to lay out the static
            # skeleton before the WebSocket attaches.
            "devices": list(session.devices),
        },
        json_payload={"session": summary},
    )


# ---------------------------------------------------------------------------
# POST /run/{sid}/cancel — operator-initiated cancellation
# ---------------------------------------------------------------------------


@router.post("/run/{sid}/cancel")
async def run_cancel(
    request: Request,
    sid: str,
    state: AppState = Depends(require_auth),
    registry: RunRegistry = Depends(get_run_registry),
) -> Response:
    """Cancel an in-flight run and redirect back to its live page.

    Cancellation is idempotent: a finished run returns the same
    success-style response so an operator who hammers the button gets
    consistent UX. We deliberately do **not** remove the session from
    the registry: the operator is most likely on the live page and
    needs to see the final state ("cancelled at command N on device
    X"). Operators wanting the entry gone can refresh the form, which
    snapshots from the registry only for the recent-runs sidebar — the
    detail page is the source of truth.
    """
    session = await registry.get(sid)
    if session is None:
        raise HTTPException(
            status_code=404,
            detail=f"unknown run {sid!r}",
        )

    if not session.task.done():
        # Cancel the engine task; ``_drive`` will run its ``finally``
        # block which closes the broker and drops the WebSocket
        # subscribers via the hub sentinel. We wait briefly so a
        # subsequent GET reflects the post-cancel state, but cap the
        # wait so a stuck cleanup can't lock the request handler.
        session.task.cancel()
        try:
            await asyncio.wait_for(
                session.finished.wait(),
                timeout=CANCEL_WAIT_TIMEOUT_SECONDS,
            )
        except TimeoutError:
            _log.warning(
                "run_cancel_wait_timeout",
                session_id=sid,
                timeout=CANCEL_WAIT_TIMEOUT_SECONDS,
            )

    target = f"/run/{sid}"
    if wants_json(request):
        return JSONResponse(
            {
                "session_id": sid,
                "cancelled": True,
                "session": _summarize_session(session),
            }
        )
    return _redirect_to(request, target)


# ---------------------------------------------------------------------------
# WS /ws/run/{sid} — live event stream
# ---------------------------------------------------------------------------


@router.websocket("/ws/run/{sid}")
async def run_stream(
    websocket: WebSocket,
    sid: str,
) -> None:
    """Stream JSON-encoded execution events for ``sid`` until the run ends.

    Auth happens *before* the upgrade is accepted: ``verify_ws_auth``
    closes the socket with code ``1008`` on failure so the browser
    receives a clean failure rather than an opened-then-dropped
    socket.

    The stream interleaves replay (events that landed before the
    client connected) with live events. The client treats every
    event idempotently — that matches how xterm.js handles re-rendered
    output naturally and keeps the wire format simple (no special
    "replayed" flag needed).

    Two consumer tasks run concurrently:

    * **send loop** — drains :func:`stream_session` and writes JSON
      to the socket;
    * **receive loop** — reads (and discards) any frames the client
      sends, *only* so we notice when the browser tab closes (the
      ``WebSocketDisconnect`` tears down the send loop too).

    We intentionally do not interpret client messages: the live view
    is read-only. Cancellation lives at ``POST /run/{sid}/cancel`` so
    the operator's intent is auditable in the access log.
    """
    state = getattr(websocket.app.state, "terminalhack", None)
    registry = getattr(websocket.app.state, "terminalhack_runs", None)
    if state is None or registry is None:
        # Shouldn't be reachable in production: lifespan installs both
        # before the server starts accepting connections. Close hard
        # if it ever happens so the client surfaces an error rather
        # than hanging on an open-but-silent socket.
        await websocket.close(code=status.WS_1011_INTERNAL_ERROR)
        return

    if not await verify_ws_auth(websocket, state):
        # ``verify_ws_auth`` already closed the socket with 1008.
        return

    session = await registry.get(sid)
    if session is None:
        # Accept-then-close so the client receives a normal close frame
        # carrying the reason; closing before ``accept`` would drop
        # the upgrade entirely and the browser's ``onerror`` event
        # provides no detail. 1008 (policy violation) here means
        # "you're asking for a resource we won't expose".
        await websocket.accept()
        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason=f"unknown run {sid!r}",
        )
        return

    await websocket.accept()

    # Snapshot the session header so the client can render device
    # tiles / labels before the first event arrives. JSON keys mirror
    # ``_summarize_session`` so the client uses one shape for both
    # the initial hydration and the live event payloads.
    try:
        await websocket.send_json(
            {
                "kind": "session_snapshot",
                "session": _summarize_session(session),
            }
        )
    except (WebSocketDisconnect, RuntimeError):
        # Client dropped before we got the snapshot out — nothing to
        # clean up beyond the already-accepted socket.
        return

    send_lock = asyncio.Lock()
    send_task = asyncio.create_task(
        _send_loop(websocket, session, send_lock),
        name=f"ws-send:{sid}",
    )
    recv_task = asyncio.create_task(
        _recv_loop(websocket),
        name=f"ws-recv:{sid}",
    )
    heartbeat_task = asyncio.create_task(
        _heartbeat_loop(websocket, send_lock=send_lock),
        name=f"ws-heartbeat:{sid}",
    )
    try:
        # Whichever task finishes first determines the close path: a
        # client disconnect cancels the sender; a finished run
        # cancels the receiver. Either way we tear down the other
        # task and let the ``finally`` close the socket cleanly.
        done, pending = await asyncio.wait(
            {send_task, recv_task, heartbeat_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        for task in pending:
            # ``BaseException`` so we also swallow ``CancelledError`` (the
            # expected case for the loser of the ``FIRST_COMPLETED`` race);
            # we've already logged anything noteworthy from the ``done``
            # branch below.
            with contextlib.suppress(BaseException):
                await task
        # Surface the first task's exception (if any) for the
        # structured log; we never re-raise here because the WS
        # handler's caller is the platform and an unhandled exception
        # would log a noisy traceback for what is usually a normal
        # disconnect.
        for task in done:
            if task.cancelled():
                continue
            exc = task.exception()
            if exc is not None and not isinstance(exc, WebSocketDisconnect):
                _log.warning(
                    "ws_run_stream_task_error",
                    session_id=sid,
                    error=str(exc),
                )
    finally:
        # Idempotent close: Starlette raises ``RuntimeError`` if the
        # socket was already closed by an earlier branch (handshake
        # reject, send failure, etc).
        with contextlib.suppress(RuntimeError):
            await websocket.close()


async def _send_loop(
    websocket: WebSocket,
    session: RunSession,
    send_lock: asyncio.Lock,
) -> None:
    """Pump events from the hub to the WebSocket."""
    async for payload in stream_session(session):
        try:
            async with send_lock:
                await websocket.send_json(payload)
        except (WebSocketDisconnect, RuntimeError):
            # Either the client went away or the underlying connection
            # tore down between iterations. Either way, stop trying;
            # the outer wait_first will trip the receive loop too.
            return


async def _heartbeat_loop(
    websocket: _JsonWebSocket,
    *,
    interval_seconds: float = WS_HEARTBEAT_INTERVAL_SECONDS,
    send_lock: asyncio.Lock | None = None,
) -> None:
    """Send periodic heartbeat frames while a live WebSocket is idle.

    The frame is intentionally tiny and uses the same JSON channel as execution
    events so reverse proxies and browsers see regular traffic even if the
    underlying SSH command is silent for a long time. Send failures are normal
    disconnect signals, so the loop returns quietly and lets ``run_stream`` tear
    down the sibling tasks.
    """
    lock = send_lock if send_lock is not None else asyncio.Lock()
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            async with lock:
                await websocket.send_json({"kind": "heartbeat"})
        except (WebSocketDisconnect, RuntimeError):
            return


async def _recv_loop(websocket: WebSocket) -> None:
    """Drain client frames so we notice disconnects.

    The live view is one-way: the client never has anything actionable
    to send back. We still call ``receive`` so the framework surfaces
    the disconnect promptly; without this, the send loop would only
    learn about a closed socket on its next ``send_json`` (which can
    be many seconds later for a slow run).
    """
    while True:
        try:
            await websocket.receive_text()
        except WebSocketDisconnect:
            return


__all__ = [
    "CANCEL_WAIT_TIMEOUT_SECONDS",
    "COMMAND_MAX_LEN",
    "DEFAULT_CONCURRENCY",
    "LABEL_MAX_LEN",
    "MAX_COMMANDS_PER_RUN",
    "MAX_CONCURRENCY",
    "MIN_CONCURRENCY",
    "RECENT_RUNS_LIMIT",
    "SELECTOR_MAX_LEN",
    "WS_HEARTBEAT_INTERVAL_SECONDS",
    "router",
]
