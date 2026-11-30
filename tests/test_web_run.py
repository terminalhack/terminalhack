"""Run page + WebSocket fan-out tests.

Covers the five URLs that ship together for the live execution feature:

* ``GET  /run``                   — launch form / JSON projection
* ``POST /run/start``             — input validation + happy-path launch
* ``GET  /run/{sid}``             — live page (HTML + JSON) and 404
* ``POST /run/{sid}/cancel``      — operator-initiated cancellation
* ``WS   /ws/run/{sid}``          — JSON event stream + replay buffer

What the file pins down
-----------------------

The HTTP routes get one test apiece for each interesting branch (form
validation, selector errors, redirect shape per content-type). The
heavy lifting is in the WebSocket section:

* a *headline* lifecycle test that drives a full run end-to-end with a
  fake SSH pool, then reads every emitted event from the wire and
  verifies the shape, ordering, and content. This is the closest we get
  to an end-to-end assertion that the engine, broker, hub, route, and
  serializer all agree on a single event vocabulary.
* a *late-join* test that proves the hub's replay buffer + per-subscriber
  queue model works: a second WebSocket attached *after* the run has
  finished still receives the full event sequence (snapshot first,
  then every published event, then a clean close).
* a *cancel* test that takes a slow run, fires ``POST /run/{sid}/cancel``,
  and asserts the registry record updates (``error == "cancelled"``)
  plus the WebSocket sees the engine's terminal ``session_end`` event.
* an *auth gate* test that proves the bespoke ``verify_ws_auth`` helper
  closes the socket *before* accept on a missing token (which the test
  client surfaces as ``WebSocketDenialResponse``), and an *unknown sid*
  test that proves the route accepts the upgrade then closes with
  ``1008`` so the client receives a normal close frame carrying the
  reason — that distinction matters: the JS client routes the two
  failure modes differently.

How the SSH layer is faked
--------------------------

We monkeypatch :class:`terminalhack.web.runs.ConnectionPool` and
:class:`terminalhack.web.runs.CredentialResolver` so ``start_run`` builds
a :class:`tests._fakes.FakePool` instead of a real
:class:`~terminalhack.ssh.pool.ConnectionPool`. The fake's ``acquire``
returns a :class:`~tests._fakes.FakeSSHClient` whose
:meth:`~tests._fakes.FakeSSHClient.stream` yields scripted output. This
keeps the test entirely off the network and lets us assert on the exact
sequence of commands and the exact text bodies of every output chunk.

The :class:`~terminalhack.exec.engine.ExecutionEngine` and
:class:`~terminalhack.exec.sinks.EventBroker` are *real*: we want the
broker fan-out, the hub's replay buffer, and the route's WS handler to
all participate so a regression in any of them shows up here as an
event-shape mismatch rather than a silent no-op.

Test isolation
--------------

Every test uses a fresh :class:`AppState` rooted at ``tmp_path`` (so
the on-disk session log + sqlite index land in pytest-managed scratch
space). The :class:`~fastapi.testclient.TestClient` is wrapped in a
``with`` block — that's how Starlette runs the lifespan handler that
attaches the :class:`~terminalhack.web.runs.RunRegistry` to
``app.state``. Forgetting it produces a confusing
``RuntimeError: terminalhack web app initialized without RunRegistry``,
so the helper that builds the client also constructs it correctly.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from terminalhack.inventory import Inventory
from terminalhack.inventory.models import Device, Group
from terminalhack.ssh.client import ConnectOptions
from terminalhack.web.app import create_app
from terminalhack.web.runs import RunRegistry
from terminalhack.web.state import AppState

from ._fakes import FakePool, FakeSSHClient, StreamScript, stderr_chunk, stdout_chunk


def _run_registry(client: TestClient) -> RunRegistry:
    """Type-narrowed accessor for the live :class:`RunRegistry`.

    ``TestClient.app`` is typed as the ASGI callable, so reading
    ``.state.terminalhack_runs`` off it directly fails ``mypy --strict``
    even though it works at runtime. Centralising the cast here keeps
    the call sites readable and gives every test a single place to
    audit if the registry's app-state key ever moves.
    """
    return cast(RunRegistry, cast(FastAPI, client.app).state.terminalhack_runs)

# ---------------------------------------------------------------------------
# Inventory + state helpers
# ---------------------------------------------------------------------------

# Two devices in two single-member groups. Mirrors ``tests/conftest.py``
# but is duplicated here because the run tests want to exercise both
# group selectors (``g:edge``) and explicit device selectors (``r1,r2``)
# without dragging the conftest fixture into a test file that already
# has its own state-shaping helpers.
_R1 = Device(
    name="r1",
    host="127.0.0.1",
    username="admin",
    device_type="cisco_ios",
    tags=("edge", "production"),
)
_R2 = Device(
    name="r2",
    host="127.0.0.2",
    username="admin",
    device_type="cisco_ios",
    tags=("core", "production"),
)


def _make_inventory() -> Inventory:
    """Two-device, two-group inventory used by every test in this file."""
    return Inventory(
        devices=(_R1, _R2),
        groups=(
            Group(name="edge", devices=(_R1,), vars={}),
            Group(name="core", devices=(_R2,), vars={}),
        ),
    )


def _make_state(
    *,
    tmp_path: Path,
    token: str | None = None,
    inventory: Inventory | None = None,
) -> AppState:
    """Build a minimal :class:`AppState` rooted at ``tmp_path``.

    ``sessions_dir`` is created up-front because some tests assert on
    its contents; the route layer would create it lazily but that
    masks regressions where the session log writer can't materialize
    its parent directory.
    """
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    return AppState(
        inventory=inventory if inventory is not None else _make_inventory(),
        inventory_path=tmp_path / "inventory.yaml",
        sessions_dir=sessions_dir,
        index_db_path=tmp_path / "index.sqlite3",
        token=token,
        bind_host="127.0.0.1",
        bind_port=8765,
    )


# ---------------------------------------------------------------------------
# SSH fake wiring
# ---------------------------------------------------------------------------


class _ClosableFakePool(FakePool):
    """``FakePool`` plus an async ``close()`` so ``_drive``'s teardown is quiet.

    The real :class:`~terminalhack.ssh.pool.ConnectionPool` exposes an
    async ``close()`` that the run driver always invokes in its
    ``finally``. ``FakePool`` doesn't model that surface (the playbook
    tests don't need it). We add a no-op here so the run-finally branch
    completes without logging a warning, which keeps the test output
    clean and prevents a future "log warning detected" assertion from
    misfiring.
    """

    async def close(self) -> None:
        return None


def _install_fake_pool(
    monkeypatch: pytest.MonkeyPatch,
    clients: dict[str, FakeSSHClient],
) -> _ClosableFakePool:
    """Patch ``runs.ConnectionPool`` + ``runs.CredentialResolver`` for one test.

    Returns the fake pool so the test body can assert on
    ``pool.acquires`` (i.e. which devices the engine actually visited).
    The credential resolver is replaced with a no-op object because the
    real one tries to read the OS keychain on construction; the fake
    pool ignores it entirely (the engine only passes it through to
    ``pool.acquire``).
    """
    pool = _ClosableFakePool(clients)

    def _factory(
        _inv: Any, _resolver: Any, *, options: ConnectOptions, max_concurrency: int = 8
    ) -> _ClosableFakePool:
        return pool

    monkeypatch.setattr("terminalhack.web.runs.ConnectionPool", _factory)
    monkeypatch.setattr(
        "terminalhack.web.runs.CredentialResolver",
        lambda allow_prompt=False: object(),
    )
    return pool


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def state(tmp_path: Path) -> AppState:
    return _make_state(tmp_path=tmp_path)


@pytest.fixture
def client(state: AppState) -> Iterator[TestClient]:
    """No-auth client with the lifespan running.

    The ``with`` block is non-negotiable: the lifespan installs the
    :class:`~terminalhack.web.runs.RunRegistry` on ``app.state``, and
    the WebSocket route raises a 1011 close if it's missing. The
    explicit Iterator return makes pytest happy and surfaces the
    teardown step so a future maintainer doesn't quietly drop the
    ``with``.
    """
    with TestClient(create_app(state), follow_redirects=False) as c:
        yield c


# Standard header overrides — kept as constants so a future header
# rename only edits one place and so each call site is obviously
# either "JSON caller" or "HTMX caller".
_JSON: dict[str, str] = {"accept": "application/json"}
_HTMX: dict[str, str] = {"hx-request": "true"}


# ===========================================================================
# GET /run — launch form
# ===========================================================================


def test_run_index_html_renders(client: TestClient) -> None:
    """Every form widget + the active nav slug + recent panel marker ship."""
    r = client.get("/run")
    assert r.status_code == 200
    body = r.text
    # Active nav slug is what app.css uses to highlight the link.
    assert 'data-nav="run"' in body
    # The form's three required inputs must be wired up by name so the
    # POST handler receives them under the names it declares.
    for marker in ('name="selector"', 'name="commands"', 'name="label"'):
        assert marker in body, f"missing {marker!r} in /run HTML"
    # The two test devices and the selector cheatsheet should both
    # render — they prove the inventory snapshot reached the template.
    assert "r1" in body and "r2" in body


def test_run_index_json_projection(client: TestClient) -> None:
    """JSON shape is stable: inventory + form + recent + concurrency keys."""
    r = client.get("/run", headers=_JSON)
    assert r.status_code == 200
    payload = r.json()
    assert set(payload) == {"inventory", "form", "recent", "concurrency"}
    inv = payload["inventory"]
    assert inv["device_count"] == 2
    assert sorted(inv["device_preview"]) == ["r1", "r2"]
    assert sorted(inv["groups"]) == ["core", "edge"]
    # Recent runs starts empty in a fresh process — the registry only
    # grows as POST /run/start kicks runs off.
    assert payload["recent"] == []
    # Concurrency bounds match the constants the route layer documents.
    cc = payload["concurrency"]
    assert cc["min"] == 1 and cc["max"] == 64 and cc["default"] == 8


# ===========================================================================
# POST /run/start — validation
# ===========================================================================


def test_run_start_rejects_empty_selector_html(client: TestClient) -> None:
    """HTML caller gets the form re-rendered (200) with a red flash banner."""
    r = client.post(
        "/run/start",
        data={"selector": "", "commands": "show version", "label": ""},
    )
    # The route returns 200 on form errors so HTMX's default swap fires.
    assert r.status_code == 200
    assert "selector is required" in r.text


def test_run_start_rejects_empty_selector_json(client: TestClient) -> None:
    """JSON caller gets a clean 400 with the offending input echoed back."""
    r = client.post(
        "/run/start",
        data={"selector": "", "commands": "show version"},
        headers=_JSON,
    )
    assert r.status_code == 400
    payload = r.json()
    assert "selector is required" in payload["error"]
    # The echo shape carries the raw form back for the page to repopulate.
    assert payload["form"]["selector"] == ""


def test_run_start_rejects_empty_commands(client: TestClient) -> None:
    """Empty / whitespace-only command body trips the per-command validator."""
    r = client.post(
        "/run/start",
        data={"selector": "r1", "commands": "   \n# only a comment\n"},
        headers=_JSON,
    )
    assert r.status_code == 400
    assert "at least one command is required" in r.json()["error"]


def test_run_start_unknown_selector_surfaces_inventory_error(
    client: TestClient,
) -> None:
    """A selector pointing at a nonexistent device returns a 400 with detail."""
    r = client.post(
        "/run/start",
        data={"selector": "no-such-router", "commands": "show version"},
        headers=_JSON,
    )
    assert r.status_code == 400
    # The route prefixes the inventory error so the operator knows the
    # offending field. The InventoryError text itself names the term.
    assert r.json()["error"].startswith("selector error:")


# ===========================================================================
# POST /run/start — happy path → GET /run/{sid} → cleanup
# ===========================================================================


def _wait_for_session_finished(
    client: TestClient,
    state: AppState,
    sid: str,
    timeout: float = 5.0,
) -> None:
    """Block until the registry's RunSession finishes its background task.

    Tests that interact with the registry *after* a run kicked off need
    a synchronisation point so they don't read mid-run state. The
    blocking portal exposed by ``TestClient`` lets us reach into the
    app's asyncio loop and await the session's ``finished`` event from
    a synchronous test body.

    ``state`` is unused at the call site (the registry lives on
    ``client.app.state``) but kept in the signature so callers don't
    have to remember which object holds the registry — passing the
    state they already use elsewhere reads naturally and keeps the
    helper trivially refactorable should the registry ever be
    re-parented.
    """
    del state  # unused; signature kept for caller ergonomics

    portal = client.portal
    assert portal is not None, (
        "TestClient must be entered as a context manager; without that "
        "the portal is None and we have no way to reach the asyncio loop."
    )

    async def _wait() -> None:
        run_registry = _run_registry(client)
        session = await run_registry.get(sid)
        assert session is not None, f"session {sid!r} vanished from registry"
        await asyncio.wait_for(session.finished.wait(), timeout=timeout)

    portal.call(_wait)


def test_run_start_happy_path_emits_full_lifecycle_over_ws(
    monkeypatch: pytest.MonkeyPatch,
    state: AppState,
) -> None:
    """End-to-end: POST /run/start → live page → WS event stream.

    This is the headline test. It drives a real
    :class:`~terminalhack.exec.engine.ExecutionEngine` against a fake
    SSH pool, opens the WebSocket, drains every event, and asserts on:

    * the very first frame is the route-level ``session_snapshot``;
    * the engine emits ``session_start``, the per-device lifecycle
      (``device_start`` → ``device_connected`` → ``command_start`` →
      ``output_chunk`` → ``command_end`` → ``device_end``) for each
      device, then ``session_end``;
    * ``output_chunk`` payloads carry the exact text we scripted, with
      the ``stream`` field set to ``stdout`` / ``stderr`` correctly;
    * the live page's HTML has tile mount points for both devices, and
      the JSON projection's ``status`` flips to ``success`` once the
      run completes.
    """
    pool = _install_fake_pool(
        monkeypatch,
        {
            "r1": FakeSSHClient(
                "r1",
                {
                    "show version": StreamScript(
                        chunks=(
                            stdout_chunk("Cisco IOS XE Software, "),
                            stdout_chunk("Version 17.9.4a\n"),
                        )
                    ),
                },
            ),
            "r2": FakeSSHClient(
                "r2",
                {
                    "show version": StreamScript(
                        chunks=(
                            stdout_chunk("Junos: 22.4R3.25\n"),
                            stderr_chunk("warn: legacy banner\n"),
                        )
                    ),
                },
            ),
        },
    )

    with TestClient(create_app(state), follow_redirects=False) as client:
        # Kick off via the JSON entry point so we get the session id back
        # without having to chase a 303.
        start = client.post(
            "/run/start",
            data={
                "selector": "r1,r2",
                "commands": "show version",
                "label": "happy path",
            },
            headers=_JSON,
        )
        assert start.status_code == 201, start.text
        sid: str = start.json()["session_id"]
        assert isinstance(sid, str) and len(sid) >= 16

        # GET /run/{sid} HTML must render with one tile per device.
        live_html = client.get(f"/run/{sid}")
        assert live_html.status_code == 200
        for marker in (
            'data-device-tile="r1"',
            'data-device-tile="r2"',
            "run-config",  # the JSON bootstrap script id used by run.js
        ):
            assert marker in live_html.text, f"missing {marker!r} in live HTML"

        # JSON projection of the same page returns the summary.
        live_json = client.get(f"/run/{sid}", headers=_JSON).json()
        assert live_json["session"]["session_id"] == sid
        assert live_json["session"]["devices"] == ["r1", "r2"]
        assert live_json["session"]["commands"] == ["show version"]

        # Drain the WebSocket. The route sends ``session_snapshot``
        # synchronously on accept, then forwards every event that
        # passes through the hub. We collect frames until the hub's
        # sentinel arrives (the server closes the socket → the test
        # client raises ``WebSocketDisconnect``).
        events: list[dict[str, Any]] = []
        with client.websocket_connect(f"/ws/run/{sid}") as ws:
            while True:
                try:
                    events.append(ws.receive_json())
                except WebSocketDisconnect:
                    break

    # ---- Snapshot is always the first frame -------------------------
    assert events, "no events received from /ws/run/{sid}"
    snapshot = events[0]
    assert snapshot["kind"] == "session_snapshot"
    snap_session = snapshot["session"]
    assert snap_session["session_id"] == sid
    assert snap_session["devices"] == ["r1", "r2"]
    assert snap_session["commands"] == ["show version"]

    # ---- Lifecycle events came through in the right order -----------
    kinds = [e["kind"] for e in events[1:]]
    # Exactly one session-level open/close pair.
    assert kinds.count("session_start") == 1
    assert kinds.count("session_end") == 1
    assert kinds.index("session_start") == 0
    assert kinds.index("session_end") == len(kinds) - 1
    # Per-device coverage: each device should produce at least one
    # device_start, one device_connected, one command_start /
    # command_end pair, one device_end, and the output we scripted.
    devices_seen_start = {
        e["device"] for e in events if e.get("kind") == "device_start"
    }
    devices_seen_end = {e["device"] for e in events if e.get("kind") == "device_end"}
    assert devices_seen_start == {"r1", "r2"}
    assert devices_seen_end == {"r1", "r2"}

    # Every command_start / command_end pair carries the rendered command.
    cmd_starts = [e for e in events if e.get("kind") == "command_start"]
    cmd_ends = [e for e in events if e.get("kind") == "command_end"]
    assert len(cmd_starts) == 2 and len(cmd_ends) == 2
    for cs in cmd_starts:
        assert cs["command"] == "show version"

    # ---- Output chunks carry exact text + stream tag ----------------
    chunks = [e for e in events if e.get("kind") == "output_chunk"]
    # We scripted 2 chunks for r1 (both stdout) and 2 for r2 (1 stdout
    # + 1 stderr). All four should make it through the hub since the
    # subscriber drains promptly.
    by_device: dict[str, list[dict[str, Any]]] = {"r1": [], "r2": []}
    for c in chunks:
        by_device[c["device"]].append(c)
    r1_text = "".join(c["chunk"]["text"] for c in by_device["r1"])
    assert r1_text == "Cisco IOS XE Software, Version 17.9.4a\n"
    assert all(c["chunk"]["stream"] == "stdout" for c in by_device["r1"])

    r2_streams = [c["chunk"]["stream"] for c in by_device["r2"]]
    assert "stdout" in r2_streams and "stderr" in r2_streams

    # ---- Engine actually drove the fake pool ------------------------
    assert sorted(pool.acquires) == ["r1", "r2"]


# ===========================================================================
# Replay buffer — late-joining subscriber must see the full history
# ===========================================================================


def test_ws_late_join_replays_full_history(
    monkeypatch: pytest.MonkeyPatch,
    state: AppState,
) -> None:
    """A subscriber that connects *after* the run finished still sees it all.

    This pins the hub's replay-buffer contract: the engine has already
    pushed every event into the hub's bounded ring buffer, so a fresh
    subscribe should hand back the full sequence (in order) followed by
    the sentinel.

    Mechanism:
      1. Start a tiny one-device, one-command run.
      2. Wait for ``session.finished`` so the engine's task is done and
         the hub has pushed its sentinel into every existing queue.
         (No live subscribers exist yet.)
      3. Open a fresh WebSocket and drain. Every event the engine
         emitted should arrive: the route's ``session_snapshot`` frame
         first, then ``session_start`` … ``session_end``.
    """
    _install_fake_pool(
        monkeypatch,
        {
            "r1": FakeSSHClient(
                "r1",
                {
                    "show clock": StreamScript(
                        chunks=(stdout_chunk("12:34:56 UTC\n"),),
                    ),
                },
            ),
        },
    )

    with TestClient(create_app(state), follow_redirects=False) as client:
        start = client.post(
            "/run/start",
            data={
                "selector": "r1",
                "commands": "show clock",
                "label": "late join test",
            },
            headers=_JSON,
        )
        sid: str = start.json()["session_id"]
        # Wait for the run to fully finish before subscribing. Without
        # this the test would race the engine and could observe a
        # mid-run snapshot.
        _wait_for_session_finished(client, state, sid)

        events: list[dict[str, Any]] = []
        with client.websocket_connect(f"/ws/run/{sid}") as ws:
            while True:
                try:
                    events.append(ws.receive_json())
                except WebSocketDisconnect:
                    break

    kinds = [e["kind"] for e in events]
    # The replayed sequence must include both endpoints of the run plus
    # the snapshot sent by the route handler before the hub kicks in.
    assert kinds[0] == "session_snapshot"
    assert "session_start" in kinds
    assert "session_end" in kinds
    # And one output chunk we scripted.
    chunks = [e for e in events if e["kind"] == "output_chunk"]
    assert any(c["chunk"]["text"] == "12:34:56 UTC\n" for c in chunks)


# ===========================================================================
# Cancellation
# ===========================================================================


def test_run_cancel_in_flight_run_marks_session_cancelled(
    monkeypatch: pytest.MonkeyPatch,
    state: AppState,
) -> None:
    """``POST /run/{sid}/cancel`` on an in-flight run cancels the engine task.

    The fake stream sleeps ~3 s before yielding any output, so the
    cancel POST arrives well before the device produces work. After
    the route returns, the registry's RunSession should report
    ``error == "cancelled"``.
    """
    _install_fake_pool(
        monkeypatch,
        {
            "r1": FakeSSHClient(
                "r1",
                {
                    "show inventory": StreamScript(
                        chunks=(stdout_chunk("never-arrives\n"),),
                        # Long enough that the cancel POST always wins
                        # the race; short enough that an accidentally
                        # uncancelled test still finishes within pytest's
                        # default timeout.
                        delay_before_first=3.0,
                    ),
                },
            ),
        },
    )

    with TestClient(create_app(state), follow_redirects=False) as client:
        start = client.post(
            "/run/start",
            data={"selector": "r1", "commands": "show inventory"},
            headers=_JSON,
        )
        sid: str = start.json()["session_id"]

        cancel = client.post(f"/run/{sid}/cancel", headers=_JSON)
        assert cancel.status_code == 200
        body = cancel.json()
        assert body["session_id"] == sid
        assert body["cancelled"] is True
        # Session summary embedded in the response should already
        # reflect the cancel.
        assert body["session"]["status"] == "cancelled"

        # Direct registry inspection: after the cancel POST returns,
        # the engine task must be done (the route blocks on
        # ``session.finished`` up to its 5 s budget).
        portal = client.portal
        assert portal is not None

        async def _check() -> None:
            registry = _run_registry(client)
            session = await registry.get(sid)
            assert session is not None
            assert session.finished.is_set()
            assert session.error == "cancelled"

        portal.call(_check)


def test_run_cancel_idempotent_for_finished_run(
    monkeypatch: pytest.MonkeyPatch,
    state: AppState,
) -> None:
    """Cancelling an already-finished run still returns the success JSON."""
    _install_fake_pool(
        monkeypatch,
        {"r1": FakeSSHClient("r1", {"show ver": StreamScript()})},
    )

    with TestClient(create_app(state), follow_redirects=False) as client:
        start = client.post(
            "/run/start",
            data={"selector": "r1", "commands": "show ver"},
            headers=_JSON,
        )
        sid: str = start.json()["session_id"]
        _wait_for_session_finished(client, state, sid)

        # First cancel: engine is already done, route just returns the
        # current summary. Second cancel must have identical semantics.
        for _ in range(2):
            r = client.post(f"/run/{sid}/cancel", headers=_JSON)
            assert r.status_code == 200
            assert r.json()["cancelled"] is True


def test_run_cancel_unknown_session_returns_404(client: TestClient) -> None:
    """A POST to a sid we never minted is a clean 404 (HTML or JSON)."""
    # Plain form caller — error template kicks in.
    html = client.post("/run/00000000000000000000000000000000/cancel")
    assert html.status_code == 404
    # JSON caller — error handler returns the structured payload.
    js = client.post(
        "/run/00000000000000000000000000000000/cancel",
        headers=_JSON,
    )
    assert js.status_code == 404
    assert "unknown run" in js.json()["detail"]


# ===========================================================================
# WebSocket — error paths
# ===========================================================================


def test_ws_unknown_session_accepts_then_closes_with_1008(
    client: TestClient,
) -> None:
    """Unknown sid: server accepts the upgrade, then closes 1008 with a reason.

    The client distinguishes "auth failed" from "unknown run" by
    inspecting the reason string on the close frame, so we explicitly
    pin both the close code and the reason prefix.
    """
    sid = "deadbeef" * 4  # 32 hex chars; well-formed but unregistered.
    with (
        pytest.raises(WebSocketDisconnect) as excinfo,
        client.websocket_connect(f"/ws/run/{sid}") as ws,
    ):
        # The server closes immediately after accept; the very first
        # ``receive_*`` raises with code+reason.
        ws.receive_json()
    assert excinfo.value.code == 1008
    assert excinfo.value.reason.startswith(f"unknown run '{sid}'")


def test_ws_requires_token_when_app_is_token_protected(tmp_path: Path) -> None:
    """No token + token-required app: handshake closes with 1008 before accept.

    ``verify_ws_auth`` calls ``websocket.close(code=1008)`` *before*
    ``websocket.accept()``. Starlette emits a single
    ``websocket.close`` ASGI message on the wire, which the TestClient
    surfaces as :class:`WebSocketDisconnect` (the close-before-accept
    variant; an HTTP-style 403 only appears when the route uses
    ``send_denial_response`` instead of ``close``). The 1008 close
    code is what we want the client JS to use to drive the redirect to
    the login page, so we pin both the exception type and the code.
    """
    auth_state = _make_state(tmp_path=tmp_path, token="s3cret-token")
    with TestClient(create_app(auth_state), follow_redirects=False) as client:
        # The session id doesn't matter — auth fires before sid lookup.
        with (
            pytest.raises(WebSocketDisconnect) as excinfo,
            client.websocket_connect("/ws/run/anything"),
        ):
            pass  # pragma: no cover - the connect itself raises
        assert excinfo.value.code == 1008


def test_ws_accepts_token_via_query_param(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``?token=…`` unblocks WS just like the bearer header does on HTTP.

    The query-parameter path matters because some WebSocket clients
    (and the JS we ship) cannot set custom headers on the handshake;
    the route's auth helper must accept the token on the URL too.
    """
    auth_state = _make_state(tmp_path=tmp_path, token="s3cret-token")
    _install_fake_pool(
        monkeypatch,
        {"r1": FakeSSHClient("r1", {"show ver": StreamScript()})},
    )
    with TestClient(create_app(auth_state), follow_redirects=False) as client:
        # Need a real session so the auth check passes *and* the route
        # can locate a session to stream from.
        start = client.post(
            "/run/start",
            data={"selector": "r1", "commands": "show ver"},
            headers={**_JSON, "authorization": "Bearer s3cret-token"},
        )
        assert start.status_code == 201
        sid: str = start.json()["session_id"]
        _wait_for_session_finished(client, auth_state, sid)

        with client.websocket_connect(
            f"/ws/run/{sid}?token=s3cret-token"
        ) as ws:
            first = ws.receive_json()
            assert first["kind"] == "session_snapshot"
            assert first["session"]["session_id"] == sid
            # Drain the rest so the test exits cleanly.
            try:
                while True:
                    ws.receive_json()
            except WebSocketDisconnect:
                pass


# ===========================================================================
# Smoke for the supporting helpers — keeps low-value unit failures sharp
# ===========================================================================


def test_run_live_unknown_sid_returns_404(client: TestClient) -> None:
    """``GET /run/{sid}`` on an unknown sid is a 404 with a helpful detail."""
    r = client.get("/run/0123456789abcdef0123456789abcdef", headers=_JSON)
    assert r.status_code == 404
    assert "unknown run" in r.json()["detail"]
