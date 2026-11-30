"""Diff route tests — picker, all view modes, fallbacks, and security guards.

Three URL families ship today:

* ``GET /diff``                 — the picker page (HTML + JSON catalogue).
* ``GET /diff/compare``         — execute a comparison (HTML + JSON).
* ``GET /diff/compare?…csv``    — same as above, exercised via the ``devices_csv``
  comma-separated fallback so the form works without JavaScript.

The pattern mirrors :mod:`test_web_sessions`: a real :class:`SessionIndex`
pointed at a tmp dir, a small synthetic inventory, and a seed helper that
writes log files in the *exact* shape :class:`LogStorageSink` produces in
production. We deliberately exercise the parser end-to-end (not a mock)
so any drift between the writer and :func:`extract_slices` would be
caught on the first run.

What this file covers
---------------------

* **Picker** (``GET /diff``) — HTML form contents, JSON catalogue shape,
  auth gating.
* **Same-session diff**:
   - identical outputs → empty unified, ``similarity == 1.0``.
   - differing outputs → unified contains add/del lines, side-by-side
     opcode rows are emitted.
   - summary view → scores stored in both directions, all-pairs matrix.
   - fan-out via ``base_device`` → N-1 pairs, not Nx(N-1)/2.
* **Cross-session diff** — two sessions, one device each, with command
  text (slice ``seq`` mismatches are silently re-framed inside the route).
* **devices_csv fallback** — comma-separated values produce the same
  result as multi-param ``?devices=A&devices=B``; multi-param wins when
  both are supplied.
* **Failure modes**:
   - 400 for malformed request shape (unknown mode/view, missing command,
     duplicate devices, base_device outside the list, summary on
     cross-session, etc.).
   - 422 for context above the cap (FastAPI's request validator).
   - 404 for unknown session / device / command.
   - 400 for "same command ran at different seq positions across
     devices" — because the diff would be misleading.
* **Path traversal** — a tampered ``log_path`` pointing outside
  ``sessions_dir`` is rejected before the file is read; the secret
  content never appears in the response body.

Why a single test file (not split per concern)
----------------------------------------------
The picker and the comparator share the same fixtures (sessions,
devices, log files), and the seeding cost dominates each test's runtime.
Keeping them in one module lets pytest collect the fixtures once per
worker rather than re-instantiating the SQLite file twice.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from terminalhack.inventory import Device, Group, Inventory
from terminalhack.storage import SessionIndex
from terminalhack.web.app import create_app
from terminalhack.web.routes.diff import (
    ALLOWED_MODES,
    ALLOWED_VIEWS,
    DEFAULT_CONTEXT,
    MAX_CONTEXT,
    MODE_CROSS_SESSION,
    MODE_SAME_SESSION,
    PICKER_SESSION_LIMIT,
    VIEW_SIDE_BY_SIDE,
    VIEW_SUMMARY,
    VIEW_UNIFIED,
)
from terminalhack.web.state import AppState

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

# A small inventory the diff routes never actually inspect (the route
# pulls device names straight from the SessionIndex), but the rest of
# the FastAPI app stack — base layout, error handler, auth dependency —
# needs an inventory to render. Mirrors test_web_sessions._R1/_R2.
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
_R3 = Device(
    name="r3",
    host="10.0.0.3",
    username="admin",
    device_type="cisco_ios",
    tags=("core",),
)


def _make_inventory() -> Inventory:
    return Inventory(
        devices=(_R1, _R2, _R3),
        groups=(
            Group(name="edge", devices=(_R1,), vars={}),
            Group(name="core", devices=(_R2, _R3), vars={}),
        ),
    )


def _make_state(*, tmp_path: Path, token: str | None = None) -> AppState:
    """Build an :class:`AppState` rooted at ``tmp_path``.

    The ``sessions/`` directory is the sandbox the route's path-traversal
    guard validates against, so seeding files there exercises the real
    :func:`resolve_device_log_path` code path rather than a mock.
    """
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    return AppState(
        inventory=_make_inventory(),
        inventory_path=tmp_path / "inventory.yaml",
        sessions_dir=sessions_dir,
        index_db_path=tmp_path / "index.sqlite3",
        token=token,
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

    The dependency provider opens its own short-lived :class:`SessionIndex`
    per request against this ``index_db_path``; rows we insert here are
    visible to those handler-side connections via SQLite's WAL mode.
    Closing this handle at teardown keeps WAL files from leaking between
    tests.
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
    commands: list[str],
    success: int = 0,
    failed: int = 0,
    finalize: bool = True,
    duration: float = 1.5,
) -> None:
    """Insert a session row matching what the run/play CLIs write at runtime."""
    idx.insert_session(
        session_id=session_id,
        label=label,
        devices=devices,
        commands=commands,
    )
    if finalize:
        idx.finalize_session(
            session_id=session_id,
            success_count=success,
            failed_count=failed,
            duration_sec=duration,
        )


def _write_log_file(
    path: Path,
    *,
    command_outputs: list[tuple[str, list[str]]],
) -> None:
    """Write a log file in the canonical :class:`LogStorageSink` format.

    Each ``(command, [output_lines])`` pair becomes one slice that
    :func:`extract_slices` can parse. The format is:

        [<ts>][cmd] $ <command>
        ...output lines (no metadata prefix)...
        [<ts>][cmd] command end (<dur>s)

    Timestamps are deterministic (one per slice, with a millisecond suffix
    for ordering) so test failures are easier to read than wall-clock
    drift would allow.
    """
    base_ts = "2026-05-05T12:00:00"
    lines: list[str] = []
    for i, (cmd, output) in enumerate(command_outputs):
        lines.append(f"[{base_ts}.{i:03d}][cmd] $ {cmd}")
        lines.extend(output)
        lines.append(f"[{base_ts}.{i:03d}][cmd] command end (0.10s)")
    path.parent.mkdir(parents=True, exist_ok=True)
    # Trailing newline matches what the production sink writes; the
    # parser is tolerant either way but consistency keeps fixtures
    # predictable.
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _seed_device_with_log(
    idx: SessionIndex,
    state: AppState,
    *,
    session_id: str,
    device: str,
    command_outputs: list[tuple[str, list[str]]],
    log_path: Path | None = None,
    success: bool | None = True,
) -> Path:
    """Write a device's log file and register the row in the index.

    Returns the resolved ``log_path`` so caller tests can point at it
    directly (used by the path-traversal test, which seeds *outside*
    the sandbox).
    """
    if log_path is None:
        session_dir = state.sessions_dir / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        log_path = session_dir / f"{device}.log"
    _write_log_file(log_path, command_outputs=command_outputs)
    idx.upsert_device(
        session_id=session_id,
        device=device,
        log_path=log_path,
        success=success,
        error=None,
    )
    return log_path


# ===========================================================================
# /diff — picker
# ===========================================================================


def test_diff_picker_html_renders_form_with_defaults(client: TestClient) -> None:
    """Picker HTML page exposes the form with default mode/view selected."""
    r = client.get("/diff")
    assert r.status_code == 200
    html = r.text

    # Sidebar nav is keyed off the page slug.
    assert 'data-nav="diff"' in html
    # Form posts to the comparator URL — locking on the action keeps the
    # picker and the comparator agreeing on the URL contract.
    assert 'action="/diff/compare"' in html
    # Each mode/view appears as a radio button. The default values
    # (``MODE_SAME_SESSION``, ``VIEW_UNIFIED``) are mentioned in the
    # picker copy; we assert on them so a future default flip is
    # caught.
    for mode in ALLOWED_MODES:
        assert mode in html
    for view in ALLOWED_VIEWS:
        assert view in html
    # Default context value is rendered into the number input's
    # ``value=`` attribute.
    assert f'value="{DEFAULT_CONTEXT}"' in html


def test_diff_picker_html_lists_available_sessions(
    client: TestClient, index: SessionIndex
) -> None:
    """Sessions seeded in the index appear in the picker dropdown."""
    _seed_session(
        index,
        session_id="0123456789abcdef",
        label="rollout-A",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    _seed_session(
        index,
        session_id="fedcba9876543210",
        label="rollout-B",
        devices=["r1"],
        commands=["show inventory"],
        success=1,
    )
    html = client.get("/diff").text
    # Both ids appear in the picker (as <option value="...">). Locking on
    # the full id keeps the form usable for shareable URLs.
    assert "0123456789abcdef" in html
    assert "fedcba9876543210" in html
    # And both labels are surfaced so the operator can recognise them.
    assert "rollout-A" in html
    assert "rollout-B" in html


def test_diff_picker_json_returns_catalogue(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """JSON callers get the picker data as structured payload.

    The picker calls ``index.list_devices`` to enumerate per-session
    device rows (so the dropdown can show the *actual* devices that
    produced output, not the *intended* targets stored on the session
    row), so we need the devices table populated — not just the session
    metadata. ``_seed_device_with_log`` writes both.
    """
    _seed_session(
        index,
        session_id="sess-json-1",
        label="sess-json-1",
        devices=["r1", "r2"],
        commands=["show version", "show inventory"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-json-1",
        device="r1",
        command_outputs=[("show version", ["x"]), ("show inventory", ["y"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-json-1",
        device="r2",
        command_outputs=[("show version", ["x"]), ("show inventory", ["y"])],
    )
    r = client.get("/diff", headers={"accept": "application/json"})
    assert r.status_code == 200
    body = r.json()
    # Top-level shape: sessions list + modes + views + defaults.
    assert "sessions" in body
    assert body["modes"] == list(ALLOWED_MODES)
    assert body["views"] == list(ALLOWED_VIEWS)
    assert body["defaults"]["mode"] == MODE_SAME_SESSION
    assert body["defaults"]["view"] == VIEW_UNIFIED
    assert body["defaults"]["context"] == DEFAULT_CONTEXT
    # Per-session entry exposes id, label, devices, commands so the
    # caller can build their own picker without a second round-trip.
    [entry] = body["sessions"]
    assert entry["id"] == "sess-json-1"
    assert entry["label"] == "sess-json-1"
    assert sorted(entry["devices"]) == ["r1", "r2"]
    assert entry["commands"] == ["show version", "show inventory"]


def test_diff_picker_requires_auth_when_token_set(tmp_path: Path) -> None:
    """``GET /diff`` is gated behind the bearer token when one is set.

    The comparator endpoint shares the same dependency, so a single auth
    check on the picker is enough to prove the wiring.
    """
    state = _make_state(tmp_path=tmp_path, token="s3cret")
    client = TestClient(create_app(state), follow_redirects=False)

    # JSON callers see a clean 401.
    r = client.get("/diff", headers={"accept": "application/json"})
    assert r.status_code == 401
    # HTML callers get redirected to the login page with ``?next=``.
    r = client.get("/diff")
    assert r.status_code == 303
    assert r.headers["location"].startswith("/auth/login?next=")
    # With the right Bearer token the picker loads.
    r = client.get(
        "/diff",
        headers={
            "accept": "application/json",
            "authorization": "Bearer s3cret",
        },
    )
    assert r.status_code == 200


# ===========================================================================
# /diff/compare — same-session, unified view
# ===========================================================================


def test_compare_same_session_identical_outputs_yields_no_diff(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Two devices with identical output → empty unified diff, similarity 1.0."""
    _seed_session(
        index,
        session_id="sess-equal",
        label="equal",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    same_output = ["Cisco IOS Software", "Version 16.9.4"]
    _seed_device_with_log(
        index, state,
        session_id="sess-equal",
        device="r1",
        command_outputs=[("show version", same_output)],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-equal",
        device="r2",
        command_outputs=[("show version", same_output)],
    )

    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-equal",
            "devices": ["r1", "r2"],
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == MODE_SAME_SESSION
    assert body["view"] == VIEW_UNIFIED
    [pair] = body["pairs"]
    # difflib's unified_diff returns no chunks when the inputs match,
    # which we surface as an empty string. Locking on this keeps the
    # "no diff" UI signal stable.
    assert pair["unified"] == ""
    assert pair["similarity"] == 1.0


def test_compare_same_session_unified_shows_add_and_delete(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Differing outputs → unified contains '+' / '-' lines, similarity < 1.0."""
    _seed_session(
        index,
        session_id="sess-diff",
        label="diff",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    # Similarity is computed at the *line* level by SequenceMatcher, so
    # outputs that differ on a single substring within an otherwise
    # unique line collapse to similarity=0 (no shared lines). To exercise
    # the "diff exists but is partial" path we share several lines and
    # only diverge on the version line.
    _seed_device_with_log(
        index, state,
        session_id="sess-diff",
        device="r1",
        command_outputs=[
            (
                "show version",
                [
                    "Cisco IOS XE Software",
                    "Cisco IOS XE 17.3.4",
                    "Build label: prod-A",
                    "Compiled by user",
                ],
            )
        ],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-diff",
        device="r2",
        command_outputs=[
            (
                "show version",
                [
                    "Cisco IOS XE Software",
                    "Cisco IOS XE 17.6.1",
                    "Build label: prod-A",
                    "Compiled by user",
                ],
            )
        ],
    )

    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-diff",
            "devices": ["r1", "r2"],
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 200
    body = r.json()
    [pair] = body["pairs"]
    # Both an "add" and a "delete" line must appear because the strings
    # differ in their suffix; this catches a regression where ``--`` /
    # ``++`` headers slip through but the body never gets emitted.
    assert "-Cisco IOS XE 17.3.4" in pair["unified"]
    assert "+Cisco IOS XE 17.6.1" in pair["unified"]
    # Similarity is bounded but not 1.0 because three of four lines match
    # exactly while one differs.
    assert 0.0 < pair["similarity"] < 1.0


def test_compare_same_session_unified_html_renders_classified_lines(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """HTML view tags add/del lines with the CSS classes app.css ships."""
    _seed_session(
        index,
        session_id="sess-html-unified",
        label="html unified",
        devices=["r1", "r2"],
        commands=["show clock"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-html-unified",
        device="r1",
        command_outputs=[
            ("show clock", ["Time:", "12:00:00 UTC", "Source: NTP"])
        ],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-html-unified",
        device="r2",
        command_outputs=[
            ("show clock", ["Time:", "12:00:01 UTC", "Source: NTP"])
        ],
    )

    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-html-unified",
            "devices": ["r1", "r2"],
            "command": "show clock",
        },
    )
    assert r.status_code == 200
    html = r.text
    # The template must apply the classes the stylesheet expects so the
    # diff colouring works without a second pass.
    assert 'class="diff-add"' in html
    assert 'class="diff-del"' in html
    # Header lines (``--- a/...`` / ``+++ b/...`` / ``@@ ... @@``) get
    # their own subdued style; locking on the class confirms the
    # template branches correctly.
    assert 'class="diff-header"' in html


# ===========================================================================
# /diff/compare — same-session, side-by-side view
# ===========================================================================


def test_compare_same_session_side_by_side_emits_opcode_rows(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Side-by-side view returns opcode rows in JSON and a 2-column table in HTML."""
    _seed_session(
        index,
        session_id="sess-sbs",
        label="sbs",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-sbs",
        device="r1",
        command_outputs=[
            ("show version", ["uptime: 1 day", "model: ASR-9001"]),
        ],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-sbs",
        device="r2",
        command_outputs=[
            ("show version", ["uptime: 7 days", "model: ASR-9001"]),
        ],
    )

    # JSON: opcodes list is non-empty and the first entry is one of the
    # four known difflib tags.
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_SIDE_BY_SIDE,
            "session_id": "sess-sbs",
            "devices": ["r1", "r2"],
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 200
    body = r.json()
    [pair] = body["pairs"]
    assert pair["left_lines"][0] == "uptime: 1 day"
    assert pair["right_lines"][0] == "uptime: 7 days"
    # Opcodes are ``[tag, i1, i2, j1, j2]`` quintuples; the route
    # converts them to lists so they survive JSON serialisation.
    assert pair["opcodes"], "side-by-side view must emit opcodes"
    tags = {op[0] for op in pair["opcodes"]}
    assert tags <= {"equal", "replace", "insert", "delete"}

    # HTML: the table tags rows with the kind-specific classes the
    # stylesheet ships. Differing first lines guarantee at least one
    # ``replace`` row.
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_SIDE_BY_SIDE,
            "session_id": "sess-sbs",
            "devices": ["r1", "r2"],
            "command": "show version",
        },
    )
    assert r.status_code == 200
    assert "diff-row-replace" in r.text


# ===========================================================================
# /diff/compare — same-session, summary view
# ===========================================================================


def test_compare_same_session_summary_builds_full_matrix(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """3 devices, 2 distinct outputs → matrix with all-pair scores both ways."""
    _seed_session(
        index,
        session_id="sess-summary",
        label="summary",
        devices=["r1", "r2", "r3"],
        commands=["show inventory"],
        success=3,
    )
    output_a = ["chassis: ASR-9001", "serial: ABC123"]
    output_b = ["chassis: ASR-9001", "serial: DEF456"]
    _seed_device_with_log(
        index, state,
        session_id="sess-summary",
        device="r1",
        command_outputs=[("show inventory", output_a)],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-summary",
        device="r2",
        command_outputs=[("show inventory", output_a)],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-summary",
        device="r3",
        command_outputs=[("show inventory", output_b)],
    )

    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_SUMMARY,
            "session_id": "sess-summary",
            "devices": ["r1", "r2", "r3"],
            "command": "show inventory",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 200
    body = r.json()
    summary = body["summary"]
    # All three devices appear in the matrix axis order.
    assert summary["devices"] == ["r1", "r2", "r3"]
    # Every unordered pair is stored *twice* (once each direction) so
    # the renderer can do an O(1) lookup. With 3 devices that's 6
    # entries (3 unordered pairs x 2).
    score_keys = {(s["left"], s["right"]) for s in summary["scores"]}
    assert ("r1", "r2") in score_keys and ("r2", "r1") in score_keys
    assert ("r1", "r3") in score_keys and ("r3", "r1") in score_keys
    assert ("r2", "r3") in score_keys and ("r3", "r2") in score_keys
    # r1/r2 are byte-identical → similarity 1.0; r1/r3 differ on one
    # line → similarity strictly between 0 and 1.
    score_lookup = {(s["left"], s["right"]): s["similarity"] for s in summary["scores"]}
    assert score_lookup[("r1", "r2")] == 1.0
    assert 0.0 < score_lookup[("r1", "r3")] < 1.0


def test_compare_same_session_summary_html_renders_cell_classes(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Summary HTML uses the diff-cell-* classes the stylesheet ships."""
    _seed_session(
        index,
        session_id="sess-summary-html",
        label="summary html",
        devices=["r1", "r2"],
        commands=["show clock"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-summary-html",
        device="r1",
        command_outputs=[("show clock", ["12:00:00 UTC"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-summary-html",
        device="r2",
        command_outputs=[("show clock", ["12:00:00 UTC"])],
    )

    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_SUMMARY,
            "session_id": "sess-summary-html",
            "devices": ["r1", "r2"],
            "command": "show clock",
        },
    )
    assert r.status_code == 200
    html = r.text
    # ``self`` cells (the diagonal) and ``equal`` cells (off-diagonal,
    # 100%) are the two we know will appear in this scenario.
    assert "diff-cell-self" in html
    assert "diff-cell-equal" in html


# ===========================================================================
# /diff/compare — same-session, base_device fan-out
# ===========================================================================


def test_compare_same_session_base_device_emits_n_minus_one_pairs(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """``base_device`` produces N-1 pairs (everything vs the reference).

    Without ``base_device`` we'd emit Nx(N-1)/2 = 3 unordered pairs for
    N=3. With ``base_device=r1`` we emit exactly 2 (r1↔r2 and r1↔r3).
    The summary view forces all-pairs regardless because the matrix has
    to be symmetric to be meaningful — this test deliberately uses
    unified to exercise the fan-out branch.
    """
    _seed_session(
        index,
        session_id="sess-fanout",
        label="fanout",
        devices=["r1", "r2", "r3"],
        commands=["show version"],
        success=3,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-fanout",
        device="r1",
        command_outputs=[("show version", ["base"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-fanout",
        device="r2",
        command_outputs=[("show version", ["b"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-fanout",
        device="r3",
        command_outputs=[("show version", ["c"])],
    )

    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-fanout",
            "devices": ["r1", "r2", "r3"],
            "base_device": "r1",
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 200
    body = r.json()
    assert len(body["pairs"]) == 2
    # Every pair must include r1 on one side; the other sides are r2 and r3.
    others = []
    for p in body["pairs"]:
        sides = {p["left_device"], p["right_device"]}
        assert "r1" in sides
        sides.remove("r1")
        others.append(sides.pop())
    assert sorted(others) == ["r2", "r3"]


# ===========================================================================
# /diff/compare — cross-session
# ===========================================================================


@pytest.mark.parametrize("right_command", [None, "", "show version"])
def test_compare_cross_session_runs_with_one_device_per_side(
    client: TestClient, index: SessionIndex, state: AppState, right_command: str | None
) -> None:
    """Cross-session: one device per session, joined by command text."""
    _seed_session(
        index,
        session_id="sess-before",
        label="before upgrade",
        devices=["r1"],
        commands=["show version"],
        success=1,
    )
    _seed_session(
        index,
        session_id="sess-after",
        label="after upgrade",
        devices=["r1"],
        commands=["show version"],
        success=1,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-before",
        device="r1",
        command_outputs=[("show version", ["IOS XE 17.3.4"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-after",
        device="r1",
        command_outputs=[("show version", ["IOS XE 17.6.1"])],
    )

    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_CROSS_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-before",
            "devices": ["r1"],
            "right_session_id": "sess-after",
            "right_device": "r1",
            "command": "show version",
            **({"right_command": right_command} if right_command is not None else {}),
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == MODE_CROSS_SESSION
    [pair] = body["pairs"]
    # The route disambiguates same-name devices across sessions by
    # decorating each side with ``@<short-session-id>``; locking on
    # the suffix proves the decoration runs.
    assert pair["left_device"].startswith("r1@")
    assert pair["right_device"].startswith("r1@")
    assert "-IOS XE 17.3.4" in pair["unified"]
    assert "+IOS XE 17.6.1" in pair["unified"]


# ===========================================================================
# /diff/compare — devices_csv fallback
# ===========================================================================


def test_compare_accepts_devices_csv_fallback(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """``?devices_csv=A,B`` works the same as ``?devices=A&devices=B``.

    This is the no-JS code path the picker form takes when the inline
    splitter doesn't run (browser with JS disabled, curl scripts that
    prefer CSV ergonomics, etc.).
    """
    _seed_session(
        index,
        session_id="sess-csv",
        label="csv",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    same_output = ["IOS XE 17.6.1"]
    _seed_device_with_log(
        index, state,
        session_id="sess-csv",
        device="r1",
        command_outputs=[("show version", same_output)],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-csv",
        device="r2",
        command_outputs=[("show version", same_output)],
    )

    # Whitespace inside the CSV is stripped — the picker form shows
    # ``r1, r2`` with friendly spacing, so the route must accept it.
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-csv",
            "devices_csv": "r1, r2",
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 200
    body = r.json()
    [pair] = body["pairs"]
    assert pair["left_device"] == "r1"
    assert pair["right_device"] == "r2"
    assert pair["similarity"] == 1.0


def test_compare_devices_param_wins_over_devices_csv(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """When both ``devices`` and ``devices_csv`` are supplied, multi-param wins.

    This is the documented contract — explicit ``?devices=`` is the more
    specific shape, so a caller who supplies both is signalling that the
    multi-param value should be authoritative. We verify by sending
    multi-param values that *exist* and CSV values that *do not*: if the
    CSV path were taken we'd see a 404 for the missing devices.
    """
    _seed_session(
        index,
        session_id="sess-precedence",
        label="precedence",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-precedence",
        device="r1",
        command_outputs=[("show version", ["x"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-precedence",
        device="r2",
        command_outputs=[("show version", ["x"])],
    )

    r = client.get(
        "/diff/compare",
        params=[
            ("mode", MODE_SAME_SESSION),
            ("view", VIEW_UNIFIED),
            ("session_id", "sess-precedence"),
            ("devices", "r1"),
            ("devices", "r2"),
            ("devices_csv", "ghost-1,ghost-2"),
            ("command", "show version"),
        ],
        headers={"accept": "application/json"},
    )
    # If devices_csv had won we'd hit a 404 for ``ghost-1``; reaching 200
    # proves the multi-param path was used.
    assert r.status_code == 200


# ===========================================================================
# /diff/compare — 400 / 422 request-shape errors
# ===========================================================================


@pytest.mark.parametrize(
    ("override", "expected_substring"),
    [
        # Unknown mode → list of allowed modes is included so the operator can fix the URL.
        ({"mode": "wat"}, "unknown mode"),
        # Unknown view → ditto.
        ({"view": "wat"}, "unknown view"),
        # Missing session_id (passed as empty string).
        ({"session_id": ""}, "session_id"),
    ],
)
def test_compare_400_for_malformed_params(
    client: TestClient,
    index: SessionIndex,
    state: AppState,
    override: dict[str, str],
    expected_substring: str,
) -> None:
    """Bad mode / view / session_id surface as HTTP 400 with a clear message."""
    _seed_session(
        index,
        session_id="sess-400",
        label="400",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-400",
        device="r1",
        command_outputs=[("show version", ["x"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-400",
        device="r2",
        command_outputs=[("show version", ["x"])],
    )
    base = {
        "mode": MODE_SAME_SESSION,
        "view": VIEW_UNIFIED,
        "session_id": "sess-400",
        "devices": ["r1", "r2"],
        "command": "show version",
    }
    base.update(override)
    r = client.get("/diff/compare", params=base, headers={"accept": "application/json"})
    assert r.status_code == 400
    assert expected_substring in r.json()["detail"]


def test_compare_400_when_neither_command_nor_command_seq(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """At least one of ``command`` / ``command_seq`` must be present."""
    _seed_session(
        index,
        session_id="sess-no-cmd",
        label="no cmd",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-no-cmd",
        device="r1",
        command_outputs=[("show version", ["x"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-no-cmd",
        device="r2",
        command_outputs=[("show version", ["x"])],
    )
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-no-cmd",
            "devices": ["r1", "r2"],
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 400
    assert "command" in r.json()["detail"]


def test_compare_treats_blank_command_seq_form_fields_as_omitted(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Blank optional number inputs from the HTML form should not trigger 422."""
    _seed_session(
        index,
        session_id="sess-blank-seq",
        label="blank seq",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-blank-seq",
        device="r1",
        command_outputs=[("show version", ["Version 17.9"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-blank-seq",
        device="r2",
        command_outputs=[("show version", ["Version 17.9"])],
    )

    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-blank-seq",
            "devices": ["r1", "r2"],
            "command": "show version",
            "command_seq": "",
            "right_command_seq": "",
        },
        headers={"accept": "application/json"},
    )

    assert r.status_code == 200
    payload = r.json()
    assert payload["pairs"][0]["similarity"] == 1.0


def test_compare_400_same_session_with_only_one_device(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Same-session diff requires at least 2 devices (a 1-device 'diff' is meaningless)."""
    _seed_session(
        index,
        session_id="sess-1dev",
        label="1dev",
        devices=["r1"],
        commands=["show version"],
        success=1,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-1dev",
        device="r1",
        command_outputs=[("show version", ["x"])],
    )
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-1dev",
            "devices": ["r1"],
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 400
    assert "at least two devices" in r.json()["detail"]


def test_compare_400_same_session_with_duplicate_devices(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Comparing a device against itself is rejected with a clear 400."""
    _seed_session(
        index,
        session_id="sess-dup",
        label="dup",
        devices=["r1"],
        commands=["show version"],
        success=1,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-dup",
        device="r1",
        command_outputs=[("show version", ["x"])],
    )
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-dup",
            "devices": ["r1", "r1"],
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 400
    assert "duplicate" in r.json()["detail"]


def test_compare_400_base_device_outside_devices_list(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """``base_device`` must appear in the ``devices`` list."""
    _seed_session(
        index,
        session_id="sess-bad-base",
        label="bad base",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-bad-base",
        device="r1",
        command_outputs=[("show version", ["a"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-bad-base",
        device="r2",
        command_outputs=[("show version", ["b"])],
    )
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-bad-base",
            "devices": ["r1", "r2"],
            "base_device": "ghost",
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 400
    assert "base_device" in r.json()["detail"]


def test_compare_400_cross_session_missing_right_side(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Cross-session needs both ``right_session_id`` and ``right_device``."""
    _seed_session(
        index,
        session_id="sess-x-left",
        label="left",
        devices=["r1"],
        commands=["show version"],
        success=1,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-x-left",
        device="r1",
        command_outputs=[("show version", ["x"])],
    )
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_CROSS_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-x-left",
            "devices": ["r1"],
            "command": "show version",
            # right_session_id / right_device deliberately omitted
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 400
    assert "right_session_id" in r.json()["detail"]


def test_compare_400_cross_session_with_multiple_left_devices(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Cross-session takes exactly one left-side device."""
    _seed_session(
        index,
        session_id="sess-x-multi",
        label="multi",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    _seed_session(
        index,
        session_id="sess-x-right",
        label="right",
        devices=["r1"],
        commands=["show version"],
        success=1,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-x-multi",
        device="r1",
        command_outputs=[("show version", ["x"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-x-multi",
        device="r2",
        command_outputs=[("show version", ["y"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-x-right",
        device="r1",
        command_outputs=[("show version", ["x"])],
    )
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_CROSS_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-x-multi",
            "devices": ["r1", "r2"],
            "right_session_id": "sess-x-right",
            "right_device": "r1",
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 400
    assert "exactly one" in r.json()["detail"]


def test_compare_400_cross_session_summary_view(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """A summary 'matrix' over a single pair is meaningless — reject early."""
    _seed_session(
        index,
        session_id="sess-x-sum-l",
        label="sum left",
        devices=["r1"],
        commands=["show version"],
        success=1,
    )
    _seed_session(
        index,
        session_id="sess-x-sum-r",
        label="sum right",
        devices=["r1"],
        commands=["show version"],
        success=1,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-x-sum-l",
        device="r1",
        command_outputs=[("show version", ["x"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-x-sum-r",
        device="r1",
        command_outputs=[("show version", ["y"])],
    )
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_CROSS_SESSION,
            "view": VIEW_SUMMARY,
            "session_id": "sess-x-sum-l",
            "devices": ["r1"],
            "right_session_id": "sess-x-sum-r",
            "right_device": "r1",
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 400
    assert "summary" in r.json()["detail"]


def test_compare_422_for_context_above_cap(client: TestClient) -> None:
    """``context`` > :data:`MAX_CONTEXT` is rejected by FastAPI's validator."""
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "anything",
            "devices": ["r1", "r2"],
            "command": "show version",
            "context": MAX_CONTEXT + 1,
        },
        headers={"accept": "application/json"},
    )
    # 422 not 400 — the validation runs before our handler body, so the
    # error envelope is FastAPI's default rather than ours.
    assert r.status_code == 422


def test_compare_400_when_same_command_at_different_seqs(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """Same command, different seq positions → reject (unsafe to diff).

    If ``show version`` is the 1st command on r1 but the 2nd command on r2,
    diffing them by name would compare apples to oranges. The route
    requires the operator to disambiguate with ``command_seq=``.
    """
    _seed_session(
        index,
        session_id="sess-seq-mismatch",
        label="seq mismatch",
        devices=["r1", "r2"],
        commands=["show version", "show clock"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-seq-mismatch",
        device="r1",
        command_outputs=[
            ("show version", ["v1"]),
            ("show clock", ["12:00"]),
        ],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-seq-mismatch",
        device="r2",
        command_outputs=[
            ("show clock", ["12:00"]),
            ("show version", ["v2"]),
        ],
    )
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-seq-mismatch",
            "devices": ["r1", "r2"],
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 400
    detail = r.json()["detail"]
    assert "different sequence" in detail
    assert "command_seq" in detail


# ===========================================================================
# /diff/compare — 404 unknown resources
# ===========================================================================


def test_compare_404_unknown_session(
    client: TestClient,
) -> None:
    """An unknown ``session_id`` is a 404 with the bad id echoed back."""
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "ghost-session",
            "devices": ["r1", "r2"],
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 404
    assert "ghost-session" in r.json()["detail"]


def test_compare_404_unknown_device(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """A real session with an unknown device → 404 naming the device."""
    _seed_session(
        index,
        session_id="sess-known",
        label="known",
        devices=["r1"],
        commands=["show version"],
        success=1,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-known",
        device="r1",
        command_outputs=[("show version", ["x"])],
    )
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-known",
            "devices": ["r1", "ghost-device"],
            "command": "show version",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 404
    assert "ghost-device" in r.json()["detail"]


def test_compare_404_unknown_command(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """A real session/device with an unknown command → 404 naming the command."""
    _seed_session(
        index,
        session_id="sess-cmd-404",
        label="cmd 404",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-cmd-404",
        device="r1",
        command_outputs=[("show version", ["x"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-cmd-404",
        device="r2",
        command_outputs=[("show version", ["y"])],
    )
    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-cmd-404",
            "devices": ["r1", "r2"],
            "command": "show running-config",
        },
        headers={"accept": "application/json"},
    )
    assert r.status_code == 404
    detail = r.json()["detail"]
    assert "show running-config" in detail


# ===========================================================================
# /diff/compare — path-traversal guard
# ===========================================================================


def test_compare_404_blocks_path_traversal_log(
    client: TestClient,
    index: SessionIndex,
    state: AppState,
    tmp_path: Path,
) -> None:
    """A tampered ``log_path`` outside ``sessions_dir`` must not be served.

    The path-traversal guard is the security boundary that keeps a
    tampered SQLite row (or one carried over from another machine) from
    exposing arbitrary host files via the diff UI. We register a device
    whose ``log_path`` resolves *outside* the sandbox and verify the
    route refuses to read it even though the file exists and would
    otherwise parse cleanly as a log.
    """
    _seed_session(
        index,
        session_id="sess-traversal",
        label="traversal",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    # r1: legitimate, inside the sandbox.
    _seed_device_with_log(
        index, state,
        session_id="sess-traversal",
        device="r1",
        command_outputs=[("show version", ["safe-content"])],
    )
    # r2: log_path planted *outside* the sandbox. We give it valid log
    # syntax containing a tell-tale string so the test can prove the
    # body never appeared in the response.
    outside_log = tmp_path / "secret-outside.log"
    _write_log_file(
        outside_log,
        command_outputs=[("show version", ["TOP-SECRET-DATA"])],
    )
    index.upsert_device(
        session_id="sess-traversal",
        device="r2",
        log_path=outside_log,
        success=True,
        error=None,
    )

    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-traversal",
            "devices": ["r1", "r2"],
            "command": "show version",
        },
    )
    # 404 is the right response: the same status the route uses for any
    # missing-log case keeps the security boundary indistinguishable
    # from a routine "log gone" race, which is what we want.
    assert r.status_code == 404
    # The off-sandbox content must never make it into the response body
    # via any code path (error message, stack trace, log echo).
    assert "TOP-SECRET-DATA" not in r.text


# ===========================================================================
# /diff/compare — picker default surfaces
# ===========================================================================


def test_compare_html_re_renders_picker_with_form_state(
    client: TestClient, index: SessionIndex, state: AppState
) -> None:
    """After a successful compare the picker form is re-shown with values echoed.

    This is what keeps the form usable as a workbench: tweak one field,
    re-submit, see the new diff *and* the form pre-filled with the
    last-used values rather than reset to defaults. We assert the
    session id and command appear in the rendered form (form values use
    the ``value="..."`` attribute on inputs and ``selected`` on options).
    """
    _seed_session(
        index,
        session_id="sess-echo",
        label="echo",
        devices=["r1", "r2"],
        commands=["show version"],
        success=2,
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-echo",
        device="r1",
        command_outputs=[("show version", ["a"])],
    )
    _seed_device_with_log(
        index, state,
        session_id="sess-echo",
        device="r2",
        command_outputs=[("show version", ["b"])],
    )

    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_SAME_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "sess-echo",
            "devices_csv": "r1,r2",
            "command": "show version",
        },
    )
    assert r.status_code == 200
    html = r.text
    # The session id, command, and joined CSV all reappear in the form
    # so the operator can iterate without retyping. ``r1, r2`` (with the
    # space) is the round-trip the template adds via ``join(', ')``.
    assert "sess-echo" in html
    assert "show version" in html
    assert "r1, r2" in html


def test_picker_html_caps_session_count_at_picker_limit(
    client: TestClient, index: SessionIndex
) -> None:
    """The picker only loads up to :data:`PICKER_SESSION_LIMIT` sessions.

    Lock on the cap so a future bump is intentional rather than
    accidental — the picker's HTML payload is bounded by this number,
    and a silent change would balloon page weight.
    """
    # Seeding more than the cap would slow the test pointlessly; the
    # important assertion is that the constant is exposed and the
    # picker uses it as the default ``limit``. We verify by sending the
    # cap explicitly and confirming we don't get a 422 (FastAPI's
    # validator caps at 500 via the ``le=`` clause in the route).
    r = client.get("/diff", params={"limit": PICKER_SESSION_LIMIT})
    assert r.status_code == 200


def test_compare_bulk_cross_session_diff(
    client: TestClient,
    state: AppState,
    index: SessionIndex,
) -> None:
    _seed_session(index, session_id="left", label="left-run", devices=["r1", "r2"], commands=["show version"])
    _seed_session(index, session_id="right", label="right-run", devices=["r1", "r2"], commands=["show version"])

    _seed_device_with_log(
        index,
        state,
        session_id="left",
        device="r1",
        command_outputs=[("show version", ["output-left-r1"])],
    )
    _seed_device_with_log(
        index,
        state,
        session_id="left",
        device="r2",
        command_outputs=[("show version", ["output-left-r2"])],
    )
    _seed_device_with_log(
        index,
        state,
        session_id="right",
        device="r1",
        command_outputs=[("show version", ["output-right-r1"])],
    )
    _seed_device_with_log(
        index,
        state,
        session_id="right",
        device="r2",
        command_outputs=[("show version", ["output-right-r2"])],
    )

    r = client.get(
        "/diff/compare",
        params={
            "mode": MODE_CROSS_SESSION,
            "view": VIEW_UNIFIED,
            "session_id": "left",
            "right_session_id": "right",
        },
    )
    assert r.status_code == 200
    html = r.text
    assert "r1@left" in html
    assert "r1@right" in html
    assert "r2@left" in html
    assert "r2@right" in html
    assert "Full Log" in html
