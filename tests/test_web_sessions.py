"""Sessions route tests — list, detail, and raw device-log retrieval.

Three URL families are exercised:

* ``GET /sessions``                                   — list (HTML + JSON).
* ``GET /sessions/{id}``                              — detail (HTML + JSON,
  plus 404 for unknown ids).
* ``GET /sessions/{id}/devices/{device}/log``         — raw log content
  (``text/plain`` by default, JSON via ``Accept: application/json``,
  ``?tail=`` query support, and a path-traversal guard against tampered
  ``log_path`` columns in the SQLite index).

The pattern mirrors :mod:`test_web_home`: real :class:`SessionIndex`
under a tmp dir, a small synthetic inventory, and seed helpers that mirror
the shape :class:`LogStorageSink` would produce in production. We
deliberately avoid mocking the index so any schema / contract drift in
``terminalhack.storage`` is caught immediately rather than on first run.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from terminalhack.inventory import Device, Group, Inventory
from terminalhack.storage import SessionIndex
from terminalhack.web.app import create_app
from terminalhack.web.routes.sessions import (
    DEFAULT_LIST_LIMIT,
    MAX_LIST_LIMIT,
)
from terminalhack.web.state import AppState

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_R1 = Device(
    name="r1",
    host="10.0.0.1",
    username="admin",
    device_type="cisco_ios",
    tags=("edge",),
)
_R2 = Device(
    name="r2",
    host="10.0.0.2",
    username="admin",
    device_type="cisco_ios",
    tags=("core",),
)


def _make_inventory() -> Inventory:
    return Inventory(
        devices=(_R1, _R2),
        groups=(
            Group(name="edge", devices=(_R1,), vars={}),
            Group(name="core", devices=(_R2,), vars={}),
        ),
    )


def _make_state(*, tmp_path: Path) -> AppState:
    """Build an :class:`AppState` rooted at a tmp dir.

    The tmp ``sessions/`` directory is the sandbox the route handler uses
    to validate ``log_path`` values (path-traversal guard), so seeding
    files there means the detail / raw-log tests exercise the real
    filesystem code path rather than a mock.
    """
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    return AppState(
        inventory=_make_inventory(),
        inventory_path=tmp_path / "inventory.yaml",
        sessions_dir=sessions_dir,
        index_db_path=tmp_path / "index.sqlite3",
        token=None,
        bind_host="127.0.0.1",
        bind_port=8765,
    )


@pytest.fixture
def state(tmp_path: Path) -> AppState:
    return _make_state(tmp_path=tmp_path)


@pytest.fixture
def client(state: AppState) -> TestClient:
    return TestClient(create_app(state))


@pytest.fixture
def index(state: AppState) -> Iterator[SessionIndex]:
    """Open the same SQLite file the route handler will see.

    The dependency provider opens its own :class:`SessionIndex` per
    request against the same ``index_db_path``; rows we insert here are
    visible to those handler-side connections. Closing this handle at
    teardown keeps WAL files from leaking between tests.
    """
    idx = SessionIndex(state.index_db_path)
    try:
        yield idx
    finally:
        idx.close()


# ---------------------------------------------------------------------------
# Seeding helpers
# ---------------------------------------------------------------------------


def _seed_session(
    idx: SessionIndex,
    *,
    session_id: str,
    label: str,
    devices: list[str],
    commands: list[str] | None = None,
    success: int = 0,
    failed: int = 0,
    finalize: bool = True,
    duration: float = 1.5,
) -> None:
    """Insert a session row, optionally finalised.

    Mirrors the shape :class:`PlaybookEngine` and the run/exec CLI
    commands write at runtime, so the assertions exercise the same
    code paths as a real recording.
    """
    idx.insert_session(
        session_id=session_id,
        label=label,
        devices=devices,
        commands=commands or ["show version"],
    )
    if finalize:
        idx.finalize_session(
            session_id=session_id,
            success_count=success,
            failed_count=failed,
            duration_sec=duration,
        )


def _seed_device(
    idx: SessionIndex,
    state: AppState,
    *,
    session_id: str,
    device: str,
    log_lines: list[str] | None,
    success: bool | None = True,
    error: str | None = None,
    log_path: Path | None = None,
) -> Path:
    """Write a device log file (optional) and register it in the index.

    Returns the path that was stored in ``log_path`` so the test can
    point at it directly when needed (e.g., to assert what the route
    returned vs. what was on disk).

    ``log_path=None``         → use the conventional sandbox layout
                                ``sessions/<session_id>/<device>.log``.
    ``log_path=<other path>`` → caller supplies a custom path
                                (used by the path-traversal test to
                                point *outside* the sandbox).
    ``log_lines=None``        → don't create the file (lets us cover
                                "log file missing" separately from
                                "log_path rejected by sandbox").
    """
    if log_path is None:
        session_dir = state.sessions_dir / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        log_path = session_dir / f"{device}.log"
    if log_lines is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    idx.upsert_device(
        session_id=session_id,
        device=device,
        log_path=log_path,
        success=success,
        error=error,
    )
    return log_path


# ===========================================================================
# /sessions — list
# ===========================================================================


def test_sessions_list_json_empty_state(client: TestClient) -> None:
    """No rows in the index → empty payload with the limit surfaced."""
    r = client.get("/sessions", headers={"accept": "application/json"})
    assert r.status_code == 200
    payload = r.json()["sessions"]
    # The list payload always carries the cap so callers can detect
    # "we ran out of room"; on the empty path this means total == 0
    # and the items list is empty but still present.
    assert payload["limit"] == DEFAULT_LIST_LIMIT
    assert payload["total"] == 0
    assert payload["items"] == []


def test_sessions_list_json_returns_enriched_rows(
    client: TestClient, index: SessionIndex
) -> None:
    """Each row carries the derived ``status`` and short id used by the UI."""
    _seed_session(
        index,
        session_id="0123456789abcdef",
        label="rollout",
        devices=["r1", "r2"],
        success=1,
        failed=1,
    )
    r = client.get("/sessions", headers={"accept": "application/json"})
    payload = r.json()["sessions"]
    assert payload["total"] == 1
    [row] = payload["items"]
    assert row["id"] == "0123456789abcdef"
    # ``shorten_id`` truncates to 8 chars for compact display; the test
    # treats that as a contract because the table column is sized for
    # exactly that width.
    assert row["id_short"] == "01234567"
    assert row["label"] == "rollout"
    # 1 success + 1 failure → partial.
    assert row["status"] == "partial"
    assert row["success_count"] == 1
    assert row["failed_count"] == 1
    assert row["devices"]["count"] == 2


def test_sessions_list_json_respects_limit_param(
    client: TestClient, index: SessionIndex
) -> None:
    """``?limit=`` caps the page; the cap also propagates into the payload."""
    for i in range(10):
        _seed_session(
            index,
            session_id=f"s-{i:03d}",
            label=f"run {i}",
            devices=["r1"],
            success=1,
            failed=0,
        )
    r = client.get(
        "/sessions",
        params={"limit": 3},
        headers={"accept": "application/json"},
    )
    payload = r.json()["sessions"]
    assert payload["limit"] == 3
    assert payload["total"] == 3
    assert len(payload["items"]) == 3


def test_sessions_list_json_rejects_limit_above_max(client: TestClient) -> None:
    """``?limit=`` past :data:`MAX_LIST_LIMIT` is a 422 from FastAPI's validator."""
    r = client.get(
        "/sessions",
        params={"limit": MAX_LIST_LIMIT + 1},
        headers={"accept": "application/json"},
    )
    # The route binds ``limit`` with ``le=MAX_LIST_LIMIT``, so a higher
    # value is rejected at request validation time. Locking this down
    # prevents accidental DoS via a 1M-row HTML render.
    assert r.status_code == 422


def test_sessions_list_html_renders_table_with_seed(
    client: TestClient, index: SessionIndex
) -> None:
    """HTML view shows the table, status pills, detail links, and rerun action."""
    _seed_session(
        index,
        session_id="abcdef1234567890",
        label="my rollout",
        devices=["r1"],
        success=1,
        failed=0,
    )
    r = client.get("/sessions")
    assert r.status_code == 200
    html = r.text

    # Sidebar nav is keyed off the page slug.
    assert 'data-nav="sessions"' in html
    # Heading + filter input identify the page.
    assert "All sessions" in html
    assert 'id="sessions-filter"' in html
    # Status pill class for ``success`` is the same one the dashboard uses,
    # which is the contract we want to lock down.
    assert "status-pill--ok" in html
    # The id link uses the full id in the href but the short id as text.
    assert 'href="/sessions/abcdef1234567890"' in html
    assert "abcdef12" in html
    assert 'action="/sessions/abcdef1234567890/rerun"' in html
    assert "Run again" in html


def test_session_rerun_json_starts_new_run_from_history(
    monkeypatch: pytest.MonkeyPatch,
    state: AppState,
    index: SessionIndex,
) -> None:
    """POST rerun reuses the original devices, commands, and label with a new id."""
    _seed_session(
        index,
        session_id="old-session-1",
        label="audit routers",
        devices=["r1", "r2"],
        commands=["show version", "show ip interface brief"],
        success=2,
        failed=0,
    )
    captured: dict[str, object] = {}

    async def _fake_start_run(
        state_arg: AppState,
        registry_arg: object,
        *,
        selector: str,
        commands: tuple[str, ...],
        label: str,
        stop_on_error: bool,
        max_concurrency: int,
    ) -> SimpleNamespace:
        captured.update(
            {
                "state": state_arg,
                "registry": registry_arg,
                "selector": selector,
                "commands": commands,
                "label": label,
                "stop_on_error": stop_on_error,
                "max_concurrency": max_concurrency,
            }
        )
        return SimpleNamespace(session_id="new-session-2")

    monkeypatch.setattr(
        "terminalhack.web.routes.sessions.start_run",
        _fake_start_run,
    )

    with TestClient(create_app(state), follow_redirects=False) as c:
        r = c.post(
            "/sessions/old-session-1/rerun",
            headers={"accept": "application/json"},
        )

    assert r.status_code == 201
    assert r.json() == {
        "session_id": "new-session-2",
        "redirect": "/run/new-session-2",
        "rerun_of": "old-session-1",
    }
    assert captured["state"] is state
    assert captured["selector"] == "r1,r2"
    assert captured["commands"] == ("show version", "show ip interface brief")
    assert captured["label"] == "audit routers"
    assert captured["stop_on_error"] is False


def test_sessions_list_html_empty_state_shows_cli_hint(client: TestClient) -> None:
    """The empty-state row points the operator at the recording CLI commands."""
    html = client.get("/sessions").text
    assert "No sessions recorded yet" in html
    assert "terminalhack run" in html
    assert "terminalhack play" in html


def test_sessions_list_html_renders_all_status_pill_kinds(
    client: TestClient, index: SessionIndex
) -> None:
    """Each derived status maps to its CSS pill class.

    The four-pill matrix is the contract between the route handler's
    ``session_status`` helper and the template's branch ladder; a
    regression here means the dashboard and the list page would
    silently disagree about colour.
    """
    _seed_session(
        index, session_id="ok-1", label="ok", devices=["r1"], success=1, failed=0
    )
    _seed_session(
        index, session_id="bad-1", label="bad", devices=["r1"], success=0, failed=1
    )
    _seed_session(
        index,
        session_id="mix-1",
        label="mixed",
        devices=["r1", "r2"],
        success=1,
        failed=1,
    )
    _seed_session(
        index,
        session_id="run-1",
        label="running",
        devices=["r1"],
        success=0,
        failed=0,
        finalize=False,
    )
    html = client.get("/sessions").text
    assert "status-pill--ok" in html
    assert "status-pill--err" in html
    assert "status-pill--warn" in html
    assert "status-pill--info" in html


# ===========================================================================
# /sessions/{id} — detail
# ===========================================================================


def test_session_detail_json_returns_session_devices_commands(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Detail JSON exposes session, devices, and the planned command list."""
    _seed_session(
        index,
        session_id="abcdef1234",
        label="rollout",
        devices=["r1", "r2"],
        commands=["show version", "show inventory"],
        success=2,
        failed=0,
    )
    _seed_device(
        index, state, session_id="abcdef1234", device="r1", log_lines=["r1 line"]
    )
    _seed_device(
        index, state, session_id="abcdef1234", device="r2", log_lines=["r2 line"]
    )

    r = client.get("/sessions/abcdef1234", headers={"accept": "application/json"})
    assert r.status_code == 200
    payload = r.json()
    assert payload["session"]["id"] == "abcdef1234"
    assert payload["session"]["status"] == "success"
    # Commands are surfaced verbatim from the index — no reordering, no
    # de-duping; the page's "planned commands" section depends on this.
    assert payload["commands"] == ["show version", "show inventory"]
    # Devices are sorted alphabetically by the SQL ``ORDER BY device``;
    # we assert on the names rather than the index order so the test
    # survives a future change to insertion order.
    names = sorted(d["device"] for d in payload["devices"])
    assert names == ["r1", "r2"]
    assert all(d["status"] == "success" for d in payload["devices"])


def test_session_detail_json_404_for_unknown_id(client: TestClient) -> None:
    """An unknown session id yields a 404 with the JSON error envelope."""
    r = client.get(
        "/sessions/does-not-exist",
        headers={"accept": "application/json"},
    )
    assert r.status_code == 404
    body = r.json()
    # The central error handler produces ``{"detail": ..., "status": ...}``;
    # asserting on it keeps the JSON contract stable for CLI consumers.
    assert body["status"] == 404
    assert "does-not-exist" in body["detail"]


def test_session_detail_html_renders_full_page(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """HTML detail page surfaces header, commands, devices, and log preview."""
    _seed_session(
        index,
        session_id="0123456789abcdef",
        label="my rollout",
        devices=["r1"],
        commands=["show version"],
        success=1,
        failed=0,
    )
    _seed_device(
        index,
        state,
        session_id="0123456789abcdef",
        device="r1",
        log_lines=["hello", "world"],
    )

    r = client.get("/sessions/0123456789abcdef")
    assert r.status_code == 200
    html = r.text

    # Sidebar context.
    assert 'data-nav="sessions"' in html
    # Breadcrumb back to the list.
    assert 'href="/sessions"' in html
    # Full id (in the copyable code block) and short id (in the
    # breadcrumb) both appear.
    assert "0123456789abcdef" in html
    assert "01234567" in html
    # Each major section header is present.
    assert "Planned commands" in html
    assert "Devices" in html
    assert "Log previews" in html
    # Command body is in the planned-commands list.
    assert "show version" in html
    # Device row links to the in-page anchor for its log preview.
    assert 'href="#log-r1"' in html
    # Raw-log download link uses the routed URL.
    assert 'href="/sessions/0123456789abcdef/devices/r1/log"' in html
    # The log preview content was actually rendered.
    assert "hello" in html
    assert "world" in html
    # Status pill for the device row.
    assert "status-pill--ok" in html


def test_session_detail_html_handles_missing_log_file(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """A device whose log file no longer exists shows the 'unavailable' message."""
    _seed_session(
        index,
        session_id="missing-log-1",
        label="missing log",
        devices=["r1"],
        success=1,
        failed=0,
    )
    # Register the device row but skip writing the file. The route's
    # preview loop should tolerate this and render the inline notice
    # instead of 500'ing.
    _seed_device(
        index,
        state,
        session_id="missing-log-1",
        device="r1",
        log_lines=None,
    )

    r = client.get("/sessions/missing-log-1")
    assert r.status_code == 200
    html = r.text
    assert "log unavailable" in html
    # The "no log file is available" copy from the template is what
    # operators read; coupling on it ensures we don't silently lose the
    # explanation in a future template refactor.
    assert "No log file is available" in html


def test_session_detail_html_404_renders_error_page(client: TestClient) -> None:
    """An unknown id served as HTML returns the styled error page (not JSON)."""
    r = client.get("/sessions/nope")
    assert r.status_code == 404
    # error.html extends base.html, so the sidebar nav data attribute
    # shows up; the error detail is rendered into the page body.
    assert "Error 404" in r.text
    assert "nope" in r.text


# ===========================================================================
# /sessions/{id}/devices/{device}/log — raw log
# ===========================================================================


def test_session_log_returns_full_text_by_default(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Without ``?tail=``, the endpoint returns the entire log as text/plain."""
    _seed_session(
        index,
        session_id="log-1",
        label="log test",
        devices=["r1"],
        success=1,
        failed=0,
    )
    _seed_device(
        index,
        state,
        session_id="log-1",
        device="r1",
        log_lines=["line-1", "line-2", "line-3"],
    )

    r = client.get("/sessions/log-1/devices/r1/log")
    assert r.status_code == 200
    # Default content type is text/plain so curl/tail consumers get the
    # bytes rather than a JSON envelope they have to unwrap.
    assert r.headers["content-type"].startswith("text/plain")
    body = r.text
    # File on disk ends with a trailing newline; the response preserves it.
    assert body == "line-1\nline-2\nline-3\n"


def test_session_log_supports_tail_query(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """``?tail=N`` returns only the last N lines."""
    _seed_session(
        index,
        session_id="log-tail",
        label="tail test",
        devices=["r1"],
        success=1,
        failed=0,
    )
    _seed_device(
        index,
        state,
        session_id="log-tail",
        device="r1",
        log_lines=[f"line-{i:02d}" for i in range(20)],
    )

    r = client.get("/sessions/log-tail/devices/r1/log", params={"tail": 3})
    assert r.status_code == 200
    body = r.text
    # 20 lines on disk, tail=3 → expect the last three with their trailing
    # newlines preserved (the file ends with a newline, so the last
    # element of ``readlines`` carries one too).
    assert body == "line-17\nline-18\nline-19\n"


def test_session_log_tail_zero_returns_empty(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """``?tail=0`` is a valid request and returns an empty body."""
    _seed_session(
        index,
        session_id="log-zero",
        label="tail zero",
        devices=["r1"],
        success=1,
        failed=0,
    )
    _seed_device(
        index,
        state,
        session_id="log-zero",
        device="r1",
        log_lines=["a", "b", "c"],
    )
    r = client.get("/sessions/log-zero/devices/r1/log", params={"tail": 0})
    # tail=0 must be accepted (route uses ``ge=0``) and produce an empty
    # body — useful for "show me the structure but skip the content"
    # automation flows.
    assert r.status_code == 200
    assert r.text == ""


def test_session_log_json_payload_includes_metadata(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """``Accept: application/json`` returns a structured payload."""
    _seed_session(
        index,
        session_id="log-json",
        label="json test",
        devices=["r1"],
        success=1,
        failed=0,
    )
    log_path = _seed_device(
        index,
        state,
        session_id="log-json",
        device="r1",
        log_lines=["x", "y", "z"],
    )

    r = client.get(
        "/sessions/log-json/devices/r1/log",
        headers={"accept": "application/json"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["session_id"] == "log-json"
    assert body["device"] == "r1"
    # The path is echoed back so callers can correlate with on-disk
    # tooling (rsync, log-shippers); locking on it ensures the route
    # doesn't accidentally return the *unsanitised* DB string.
    assert body["log_path"] == str(log_path.resolve())
    assert body["total_lines"] == 3
    assert body["returned_lines"] == 3
    assert body["tail"] is None
    assert body["content"] == "x\ny\nz\n"


def test_session_log_json_payload_with_tail(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """JSON tail requests echo the requested cap and the returned line count."""
    _seed_session(
        index,
        session_id="log-json-tail",
        label="json tail",
        devices=["r1"],
        success=1,
        failed=0,
    )
    _seed_device(
        index,
        state,
        session_id="log-json-tail",
        device="r1",
        log_lines=["a", "b", "c", "d", "e"],
    )

    r = client.get(
        "/sessions/log-json-tail/devices/r1/log",
        params={"tail": 2},
        headers={"accept": "application/json"},
    )
    body = r.json()
    assert body["total_lines"] == 5
    assert body["returned_lines"] == 2
    assert body["tail"] == 2
    assert body["content"] == "d\ne\n"


def test_session_log_404_unknown_session(client: TestClient) -> None:
    """An unknown session id is a 404 even before we touch device tables."""
    r = client.get("/sessions/does-not-exist/devices/r1/log")
    assert r.status_code == 404
    # We hit this branch via the path-not-found check at the top of the
    # handler; locking on the detail message confirms we didn't reach
    # the (more expensive) device-lookup step on the way.
    assert "does-not-exist" in r.text


def test_session_log_404_unknown_device(
    client: TestClient, index: SessionIndex
) -> None:
    """A known session but unknown device is a 404 with the device name echoed."""
    _seed_session(
        index,
        session_id="dev-404",
        label="missing device",
        devices=["r1"],
        success=1,
        failed=0,
    )
    # Note: we do *not* call _seed_device, so the devices table is empty
    # for this session.
    r = client.get("/sessions/dev-404/devices/ghost/log")
    assert r.status_code == 404
    assert "ghost" in r.text


def test_session_log_404_when_file_missing_from_disk(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """A registered device whose log file is missing returns a 404."""
    _seed_session(
        index,
        session_id="file-gone",
        label="file gone",
        devices=["r1"],
        success=1,
        failed=0,
    )
    # Register the device row but skip writing the file — equivalent to
    # the file being deleted out from under the index.
    _seed_device(
        index,
        state,
        session_id="file-gone",
        device="r1",
        log_lines=None,
    )
    r = client.get("/sessions/file-gone/devices/r1/log")
    # Missing files surface as 404 rather than 500 — the operator
    # sees a clean error and the route doesn't leak a stack trace.
    assert r.status_code == 404
    assert "not available" in r.text


def test_session_log_blocks_path_traversal(
    client: TestClient, index: SessionIndex, state: AppState, tmp_path: Path
) -> None:
    """A ``log_path`` outside ``sessions_dir`` must not be served.

    The path-traversal guard is the security boundary that keeps a
    tampered SQLite row (or one carried over from another machine)
    from exposing arbitrary host files via the web UI. We register a
    device whose ``log_path`` resolves *outside* the sandbox and
    verify the route refuses to read it even though the file exists.
    """
    _seed_session(
        index,
        session_id="traversal-1",
        label="traversal test",
        devices=["r1"],
        success=1,
        failed=0,
    )
    # Plant a real, readable file outside the sandbox so a buggy
    # implementation would actually leak its contents.
    outside = tmp_path / "secret.log"
    outside.write_text("secrets that must not be served\n", encoding="utf-8")
    _seed_device(
        index,
        state,
        session_id="traversal-1",
        device="r1",
        log_lines=None,
        log_path=outside,
    )

    r = client.get("/sessions/traversal-1/devices/r1/log")
    # 404 is the right response: leaking the existence of the file via
    # 403 vs. 404 would be a finer-grained signal than this endpoint
    # owes a caller.
    assert r.status_code == 404
    assert "secrets that must not be served" not in r.text


def test_session_detail_log_preview_skips_traversal_paths(
    client: TestClient, index: SessionIndex, state: AppState, tmp_path: Path
) -> None:
    """Detail page must not embed log content from outside the sandbox."""
    _seed_session(
        index,
        session_id="traversal-detail-1",
        label="traversal detail",
        devices=["r1"],
        success=1,
        failed=0,
    )
    outside = tmp_path / "leak.log"
    outside.write_text("leaked data\n", encoding="utf-8")
    _seed_device(
        index,
        state,
        session_id="traversal-detail-1",
        device="r1",
        log_lines=None,
        log_path=outside,
    )
    r = client.get("/sessions/traversal-detail-1")
    assert r.status_code == 200
    # The page renders, but the embedded preview must show "unavailable"
    # rather than leaking the off-sandbox content.
    assert "leaked data" not in r.text
    assert "log unavailable" in r.text


# ===========================================================================
# Auth wiring
# ===========================================================================


def test_sessions_routes_require_auth_when_token_set(tmp_path: Path) -> None:
    """When a token is configured, every sessions URL is gated behind login.

    The list, detail, and raw-log endpoints all share the same
    :func:`require_auth` dependency, so a single auth check on the list
    URL is enough to prove the dependency is wired everywhere.
    """
    state = AppState(
        inventory=_make_inventory(),
        inventory_path=tmp_path / "inventory.yaml",
        sessions_dir=tmp_path / "sessions",
        index_db_path=tmp_path / "index.sqlite3",
        token="s3cret",
        bind_host="127.0.0.1",
        bind_port=8765,
    )
    state.sessions_dir.mkdir()
    # Disable redirect-following so we observe the 303 to /auth/login
    # rather than the rendered login page.
    client = TestClient(create_app(state), follow_redirects=False)

    # JSON callers see a clean 401 with the WWW-Authenticate hint.
    r = client.get("/sessions", headers={"accept": "application/json"})
    assert r.status_code == 401

    # HTML callers are redirected to /auth/login with the original
    # target preserved in ``?next=``.
    r = client.get("/sessions")
    assert r.status_code == 303
    assert r.headers["location"].startswith("/auth/login?next=")

    # With the right Bearer token the list is reachable again — proves
    # the dependency, not just the rejection branch, is wired.
    r = client.get(
        "/sessions",
        headers={
            "accept": "application/json",
            "authorization": "Bearer s3cret",
        },
    )
    assert r.status_code == 200


def test_session_delete_removes_from_db_and_disk(
    client: TestClient,
    state: AppState,
    index: SessionIndex,
) -> None:
    _seed_session(index, session_id="del-session-1", label="del-label", devices=["r1"])
    log_dir = state.sessions_dir / "del-session-1"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "r1.log"
    log_file.write_text("[info] test", encoding="utf-8")
    
    _seed_device(
        index,
        state,
        session_id="del-session-1",
        device="r1",
        log_lines=None,
        log_path=log_file,
    )
    
    assert log_file.is_file()
    assert log_dir.is_dir()
    
    r = client.post("/sessions/del-session-1/delete", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/sessions"
    
    assert index.get_session("del-session-1") is None
    assert index.list_devices("del-session-1") == []
    
    assert not log_file.exists()
    assert not log_dir.exists()
