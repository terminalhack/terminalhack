"""Smoke tests for the web GUI shell.

These tests don't try to validate every page's behaviour — just that the
base layout, the error handler, and the auth redirect plumbing all work
end-to-end through Starlette's ``TestClient``. Per-route specifics get
their own files as each ``p4-web-*`` task lands.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from terminalhack.inventory import Inventory
from terminalhack.web.app import create_app
from terminalhack.web.state import AppState


def _make_state(
    *,
    tmp_path: Path,
    token: str | None = None,
    bind_host: str = "127.0.0.1",
) -> AppState:
    """Build a minimal :class:`AppState` for testing.

    The empty inventory and tmp-path-backed storage paths are enough to
    smoke-test every shell-level page; routes that actually browse
    inventory or sessions get their own fixtures later.
    """
    return AppState(
        inventory=Inventory(devices=(), groups=()),
        inventory_path=tmp_path / "inventory.yaml",
        sessions_dir=tmp_path / "sessions",
        index_db_path=tmp_path / "index.sqlite3",
        token=token,
        bind_host=bind_host,
        bind_port=8000,
    )


@pytest.fixture
def loopback_client(tmp_path: Path) -> Iterator[TestClient]:
    """Client for the no-auth loopback flavour of the server."""
    app = create_app(_make_state(tmp_path=tmp_path))
    with TestClient(app) as c:
        yield c


@pytest.fixture
def auth_client(tmp_path: Path) -> Iterator[TestClient]:
    """Client for the token-required flavour, *without* the cookie set."""
    app = create_app(_make_state(tmp_path=tmp_path, token="s3cret-token"))
    with TestClient(app) as c:
        yield c


# ---------------------------------------------------------------------------
# Loopback (no-auth) mode
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/inventory",
        "/sessions",
        "/diff",
        "/guardrails",
        "/credentials",
    ],
)
def test_loopback_shell_pages_render(loopback_client: TestClient, path: str) -> None:
    """Every navigation entry serves an HTML page with the chrome attached."""
    r = loopback_client.get(path)
    assert r.status_code == 200
    body = r.text
    # The base layout drops both of these markers; if either is missing
    # the template inheritance broke.
    assert 'data-nav=' in body
    assert "terminalhack" in body


def test_loopback_login_form_is_reachable(loopback_client: TestClient) -> None:
    """The login form is mounted even on loopback so bookmarks keep working."""
    r = loopback_client.get("/auth/login")
    assert r.status_code == 200
    assert "Sign in" in r.text


def test_loopback_unknown_path_renders_html_404(loopback_client: TestClient) -> None:
    """Browser 404s go through the styled error template, not raw JSON."""
    r = loopback_client.get("/no-such-page")
    assert r.status_code == 404
    # Error template lives in error.html and surfaces the status code
    # prominently as a heading.
    assert "404" in r.text
    assert "<html" in r.text


def test_loopback_unknown_path_returns_json_when_requested(
    loopback_client: TestClient,
) -> None:
    """``Accept: application/json`` callers get JSON 404s instead."""
    r = loopback_client.get(
        "/no-such-page",
        headers={"accept": "application/json"},
    )
    assert r.status_code == 404
    payload = r.json()
    assert payload["status"] == 404


def test_loopback_static_assets_are_mounted(loopback_client: TestClient) -> None:
    """``/static/app.css`` and ``/static/app.js`` ship with the package."""
    css = loopback_client.get("/static/app.css")
    js = loopback_client.get("/static/app.js")
    assert css.status_code == 200
    assert js.status_code == 200
    # Sanity: app.css contains our active-nav rule and app.js is the IIFE.
    assert "data-nav-link" in css.text
    assert "terminalhack" in js.text


# ---------------------------------------------------------------------------
# Token-required mode
# ---------------------------------------------------------------------------


def test_auth_protected_page_redirects_to_login(auth_client: TestClient) -> None:
    """Unauthenticated browsers get a 303 to ``/auth/login?next=…``."""
    r = auth_client.get("/inventory", follow_redirects=False)
    assert r.status_code == 303
    location = r.headers["location"]
    assert location.startswith("/auth/login")
    assert "next=" in location


def test_auth_protected_page_returns_json_401(auth_client: TestClient) -> None:
    """JSON callers get a clean 401 instead of being redirected."""
    r = auth_client.get(
        "/inventory",
        headers={"accept": "application/json"},
    )
    assert r.status_code == 401
    payload = r.json()
    assert payload["status"] == 401


def test_auth_token_via_bearer_header_is_accepted(auth_client: TestClient) -> None:
    """A valid bearer token unlocks the protected pages without a cookie."""
    r = auth_client.get(
        "/inventory",
        headers={"authorization": "Bearer s3cret-token"},
    )
    assert r.status_code == 200


def test_auth_login_post_sets_cookie_and_redirects(auth_client: TestClient) -> None:
    """Submitting the right token via the form sets ``terminalhack_token``."""
    r = auth_client.post(
        "/auth/login",
        data={"token": "s3cret-token", "next": "/inventory"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/inventory"
    # The TestClient stashes the cookie on its jar; verify subsequent GETs
    # find their way through unchallenged.
    r2 = auth_client.get("/inventory")
    assert r2.status_code == 200


def test_auth_login_open_redirect_is_blocked(auth_client: TestClient) -> None:
    """A cross-origin ``next=`` is rewritten to ``/`` to block open redirects."""
    r = auth_client.post(
        "/auth/login",
        data={"token": "s3cret-token", "next": "https://evil.example.com/"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/"
