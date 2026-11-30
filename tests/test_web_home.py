"""Home dashboard route tests.

The Dashboard pulls from two independent sources — the in-memory
:class:`Inventory` and the on-disk :class:`SessionIndex` SQLite store —
so the tests in this module focus on:

* the JSON payload shape (server, inventory snapshot, sessions block),
* the derived ``status`` for each session row (running / success /
  failed / partial),
* the empty state that fires when the SQLite index has no rows yet,
* the HTML view's ability to surface deep-links to the other nav pages.

The shell-level tests in :mod:`test_web_smoke` already cover navigation,
auth redirects, and the global error handler; this file only exercises
the dashboard's own data wiring.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from terminalhack.inventory import Device, Group, Inventory
from terminalhack.storage import SessionIndex
from terminalhack.web.app import create_app
from terminalhack.web.state import AppState

# ---------------------------------------------------------------------------
# Fixture inventory
#
# Two devices, two groups, three distinct tags — small enough that any
# off-by-one in the snapshot computation will jump out.
# ---------------------------------------------------------------------------

_R1 = Device(
    name="r1",
    host="10.0.0.1",
    username="admin",
    device_type="cisco_ios",
    tags=("edge", "production"),
)
_R2 = Device(
    name="r2",
    host="10.0.0.2",
    username="admin",
    device_type="cisco_ios",
    tags=("core", "production"),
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
    """Build an :class:`AppState` pointing at a *real* tmp SQLite index.

    Using the actual :class:`SessionIndex` (rather than a mock) keeps the
    test honest about the schema → ``list_sessions()`` → ``home.py``
    contract, which is exactly what regresses when the index schema
    changes. The tradeoff — a few extra ms of SQLite startup per test —
    is well worth it.
    """
    return AppState(
        inventory=_make_inventory(),
        inventory_path=tmp_path / "inventory.yaml",
        sessions_dir=tmp_path / "sessions",
        index_db_path=tmp_path / "index.sqlite3",
        token=None,
        bind_host="127.0.0.1",
        bind_port=8765,
    )


@pytest.fixture
def state(tmp_path: Path) -> AppState:
    return _make_state(tmp_path=tmp_path)


@pytest.fixture
def client(state: AppState) -> Iterator[TestClient]:
    with TestClient(create_app(state)) as c:
        yield c


@pytest.fixture
def index(state: AppState) -> Iterator[SessionIndex]:
    """Open the same SQLite file the route handler will see.

    The dependency provider (:func:`get_session_index`) opens its own
    :class:`SessionIndex` per request against the same ``index_db_path``,
    so any rows we insert here will be visible to the route. We close
    our handle at teardown so the WAL file doesn't leak between tests.
    """
    idx = SessionIndex(state.index_db_path)
    try:
        yield idx
    finally:
        idx.close()


# ---------------------------------------------------------------------------
# Helpers — seed the SQLite session index with rows representative of the
# four derived statuses the template needs to handle.
# ---------------------------------------------------------------------------


def _seed_session(
    idx: SessionIndex,
    *,
    session_id: str,
    label: str,
    devices: list[str],
    success: int,
    failed: int,
    finalize: bool = True,
    duration: float = 1.5,
) -> None:
    """Insert a minimally-shaped session row.

    ``finalize=False`` leaves ``ended_at`` NULL so the row maps to the
    ``running`` status in the template.
    """
    idx.insert_session(
        session_id=session_id,
        label=label,
        devices=devices,
        commands=["show version"],
    )
    if finalize:
        idx.finalize_session(
            session_id=session_id,
            success_count=success,
            failed_count=failed,
            duration_sec=duration,
        )


# ---------------------------------------------------------------------------
# JSON payload
# ---------------------------------------------------------------------------


def test_home_json_empty_index_returns_zero_sessions(client: TestClient) -> None:
    """With no sessions seeded the JSON payload reports an empty list."""
    r = client.get("/", headers={"accept": "application/json"})
    assert r.status_code == 200
    payload = r.json()

    # Server identity matches the AppState we built the client with.
    assert payload["server"]["bind_host"] == "127.0.0.1"
    assert payload["server"]["bind_port"] == 8765
    assert payload["server"]["auth_required"] is False
    assert isinstance(payload["server"]["version"], str) and payload["server"]["version"]

    # Inventory snapshot reflects the fixture (2 devices, 2 groups,
    # 3 unique tags: edge / production / core).
    assert payload["inventory"]["device_count"] == 2
    assert payload["inventory"]["group_count"] == 2
    assert payload["inventory"]["tag_count"] == 3
    assert payload["inventory"]["tags"] == ["core", "edge", "production"]

    # No SQLite rows → no session items, but the cap is still surfaced
    # so callers can know they're looking at a bounded view.
    assert payload["sessions"]["limit"] >= 1
    assert payload["sessions"]["total_recent"] == 0
    assert payload["sessions"]["items"] == []


def test_home_json_classifies_session_statuses(
    client: TestClient, index: SessionIndex
) -> None:
    """Each of the four derived statuses appears with the right label."""
    # Note: we insert in chronological order; the route returns
    # newest-first. The assertions below pick rows by id, not by index,
    # so the test stays decoupled from sort order.
    _seed_session(
        index,
        session_id="s-success-1",
        label="all good",
        devices=["r1", "r2"],
        success=2,
        failed=0,
    )
    _seed_session(
        index,
        session_id="s-failed-1",
        label="every host failed",
        devices=["r1"],
        success=0,
        failed=1,
    )
    _seed_session(
        index,
        session_id="s-partial-1",
        label="mixed result",
        devices=["r1", "r2"],
        success=1,
        failed=1,
    )
    _seed_session(
        index,
        session_id="s-running-1",
        label="still running",
        devices=["r1"],
        success=0,
        failed=0,
        finalize=False,
    )

    r = client.get("/", headers={"accept": "application/json"})
    assert r.status_code == 200
    items = {row["id"]: row for row in r.json()["sessions"]["items"]}
    # Belt-and-suspenders: confirm the route actually surfaced all four.
    assert set(items) == {
        "s-success-1",
        "s-failed-1",
        "s-partial-1",
        "s-running-1",
    }
    assert items["s-success-1"]["status"] == "success"
    assert items["s-failed-1"]["status"] == "failed"
    assert items["s-partial-1"]["status"] == "partial"
    assert items["s-running-1"]["status"] == "running"
    # Running rows must surface ``ended_at = None`` so a UI showing the
    # full timestamp can render an em-dash without crashing.
    assert items["s-running-1"]["ended_at"] is None


def test_home_json_summarizes_devices_with_overflow(
    client: TestClient, index: SessionIndex
) -> None:
    """Long device lists collapse to a head + extra count for compact display."""
    _seed_session(
        index,
        session_id="s-many-devices",
        label="big rollout",
        devices=["a", "b", "c", "d", "e"],  # 5 devices
        success=5,
        failed=0,
    )

    r = client.get("/", headers={"accept": "application/json"})
    payload = r.json()
    row = next(it for it in payload["sessions"]["items"] if it["id"] == "s-many-devices")
    assert row["devices"]["count"] == 5
    # Default head size is 3 — anything else would surprise template
    # readers, since the column has been sized assuming ~3 names + "+N".
    assert len(row["devices"]["head"]) == 3
    assert row["devices"]["head"] == ["a", "b", "c"]
    assert row["devices"]["extra"] == 2


def test_home_json_caps_to_recent_limit(
    client: TestClient, index: SessionIndex
) -> None:
    """The dashboard never returns the full session history.

    Even on a busy server the dashboard should be cheap to render. We
    pick a number larger than any plausible default cap so this test
    will catch a regression that, say, drops the LIMIT clause.
    """
    for i in range(25):
        _seed_session(
            index,
            session_id=f"s-{i:03d}",
            label=f"run {i}",
            devices=["r1"],
            success=1,
            failed=0,
        )

    r = client.get("/", headers={"accept": "application/json"})
    payload = r.json()
    limit = payload["sessions"]["limit"]
    # Sanity: the server-side cap must be smaller than the seeded count
    # for this assertion to be meaningful.
    assert limit < 25
    assert payload["sessions"]["total_recent"] == limit
    assert len(payload["sessions"]["items"]) == limit


# ---------------------------------------------------------------------------
# HTML view
# ---------------------------------------------------------------------------


def test_home_html_renders_dashboard_shell(client: TestClient) -> None:
    """The HTML view loads and surfaces the four major sections."""
    r = client.get("/")
    assert r.status_code == 200
    html = r.text

    # Section headings + aria-labels — proves the template extended
    # base.html cleanly and rendered the four major bands.
    assert "Server status" in html  # aria-label on the status strip
    assert "Inventory" in html
    assert "Recent sessions" in html
    assert "Quick actions" in html

    # Sidebar nav is set to "home" by the route, so the dashboard
    # link gets the active styling on the client.
    assert 'data-nav="home"' in html

    # Bind / version info reaches the page via the ``server`` context.
    assert "127.0.0.1:8765" in html

    # Inventory tags are rendered as <span>...</span> chips, which is
    # whitespace-stable (unlike the count cards), so we can assert on
    # the tag content directly.
    assert ">edge</span" in html
    assert ">core</span" in html
    assert ">production</span" in html

    # The quick-action grid links into the other nav pages so the
    # dashboard is a real entry point, not just a status display.
    assert 'href="/inventory"' in html
    assert 'href="/sessions"' in html
    assert 'href="/diff"' in html
    assert 'href="/guardrails"' in html


def test_home_html_empty_state_hints_at_cli(client: TestClient) -> None:
    """The empty session table tells the operator how to populate it."""
    r = client.get("/")
    html = r.text
    # The empty-state row mentions both CLI commands so a new operator
    # without sessions sees the next concrete step rather than a blank
    # table with no explanation.
    assert "No sessions recorded yet" in html
    assert "terminalhack run" in html
    assert "terminalhack play" in html


def test_home_html_renders_status_pills_for_each_kind(
    client: TestClient, index: SessionIndex
) -> None:
    """Each derived status drives the matching CSS pill class.

    Coupling the assertion to the pill class names is intentional:
    they're a stable contract because the styling lives in a single
    ``app.css`` block, and a regression in the template's status
    branching would leak out as a missing class here.
    """
    _seed_session(
        index, session_id="s-ok", label="ok", devices=["r1"], success=1, failed=0
    )
    _seed_session(
        index, session_id="s-bad", label="bad", devices=["r1"], success=0, failed=1
    )
    _seed_session(
        index,
        session_id="s-mixed",
        label="mixed",
        devices=["r1", "r2"],
        success=1,
        failed=1,
    )
    _seed_session(
        index,
        session_id="s-live",
        label="live",
        devices=["r1"],
        success=0,
        failed=0,
        finalize=False,
    )

    html = client.get("/").text
    assert "status-pill--ok" in html
    assert "status-pill--err" in html
    assert "status-pill--warn" in html
    assert "status-pill--info" in html  # used by both running + auth pill


def test_home_html_links_each_session_to_detail(
    client: TestClient, index: SessionIndex
) -> None:
    """Session ids in the table become deep-links to /sessions/<id>."""
    _seed_session(
        index,
        session_id="abcdef1234567890",
        label="link target",
        devices=["r1"],
        success=1,
        failed=0,
    )
    html = client.get("/").text
    # Full id appears in the href, while the short prefix appears as
    # display text — that gives operators a click target without
    # exposing the long SQLite key in the table cell.
    assert 'href="/sessions/abcdef1234567890"' in html
    assert "abcdef12" in html


def test_home_json_inventory_path_matches_state(
    client: TestClient, state: AppState
) -> None:
    """The reported inventory path is the *full* path, not just the basename.

    The basename version is only used in the HTML header. JSON consumers
    (CLI scripts, status dashboards) need the absolute path so they can
    correlate it with `terminalhack` configuration on disk.
    """
    payload = client.get("/", headers={"accept": "application/json"}).json()
    assert payload["server"]["inventory_path"] == str(state.inventory_path)
    assert payload["inventory"]["inventory_path"] == str(state.inventory_path)
