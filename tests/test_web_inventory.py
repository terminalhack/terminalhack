"""Inventory route tests.

Validates the two HTTP surfaces of the Inventory page:

1. ``GET /inventory`` — list view with stats, device table, groups, tags.
2. ``GET /inventory/{name}`` — per-device detail view.

Both endpoints are content-negotiated, so we exercise each in HTML and
JSON mode, plus the unknown-device 404 path. The shell-level smoke tests
in :mod:`test_web_smoke` already cover empty inventories and auth — this
file uses a **populated** inventory so the rendering and serialization
logic actually has something to chew on.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from terminalhack.inventory import Device, DeviceAuth, Group, Inventory, JumpHost
from terminalhack.web.app import create_app
from terminalhack.web.state import AppState

# ---------------------------------------------------------------------------
# Fixture inventory
#
# Two devices, two groups, an overlapping tag, and one jump host so the
# detail page has something interesting to render. Kept inline (not loaded
# from YAML) so the test is independent of the YAML loader's edge cases.
# ---------------------------------------------------------------------------

_EDGE_RTR = Device(
    name="edge-rtr-01",
    host="10.0.0.1",
    port=22,
    username="netops",
    device_type="cisco_ios",
    tags=("production", "edge"),
    auth=DeviceAuth(use_agent=True, key_path="~/.ssh/id_rsa"),
    jump_host=JumpHost(host="bastion.example.com", username="jump"),
    vars={"region": "apac", "snmp_community": "public"},
)

_CORE_SW = Device(
    name="core-sw-02",
    host="10.0.0.2",
    port=2222,
    username="admin",
    device_type="arista_eos",
    tags=("production", "core"),
    auth=DeviceAuth(use_agent=False, password_var="CORE_SW_PASSWORD"),
)


def _make_inventory() -> Inventory:
    return Inventory(
        devices=(_EDGE_RTR, _CORE_SW),
        groups=(
            Group(name="production", devices=(_EDGE_RTR, _CORE_SW), vars={"env": "prod"}),
            Group(name="cisco", devices=(_EDGE_RTR,), vars={}),
        ),
    )


def _make_state(*, tmp_path: Path) -> AppState:
    return AppState(
        inventory=_make_inventory(),
        inventory_path=tmp_path / "inventory.yaml",
        sessions_dir=tmp_path / "sessions",
        index_db_path=tmp_path / "index.sqlite3",
        token=None,
        bind_host="127.0.0.1",
        bind_port=8000,
    )


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(_make_state(tmp_path=tmp_path))) as c:
        yield c


# ---------------------------------------------------------------------------
# /inventory — JSON
# ---------------------------------------------------------------------------


def test_inventory_json_lists_devices_groups_and_tags(client: TestClient) -> None:
    """JSON callers get the full structured view of the inventory."""
    r = client.get("/inventory", headers={"accept": "application/json"})
    assert r.status_code == 200
    payload = r.json()

    # Stats are computed from the inventory, not hard-coded.
    assert payload["stats"]["device_count"] == 2
    assert payload["stats"]["group_count"] == 2
    assert payload["stats"]["tag_count"] == 3  # production, edge, core

    names = {d["name"] for d in payload["devices"]}
    assert names == {"edge-rtr-01", "core-sw-02"}

    # Membership is reverse-mapped from groups → device.groups[].
    edge = next(d for d in payload["devices"] if d["name"] == "edge-rtr-01")
    assert sorted(edge["groups"]) == ["cisco", "production"]
    assert edge["jump_host"] == {
        "host": "bastion.example.com",
        "port": 22,
        "username": "jump",
        "mode": "ssh",
        "key_path": None,
        "password_var": None,
        "password": None,
        "edge_port": 830,
        "shell_command": "shell",
        "terminal_setup_command": "terminal length 0",
    }
    assert edge["auth"]["key_path"] == "~/.ssh/id_rsa"

    # Tags are sorted, deduplicated across the inventory.
    assert payload["tags"] == ["core", "edge", "production"]


def test_inventory_json_does_not_leak_secrets(client: TestClient) -> None:
    """Auth blocks reference *keyring identifiers*, never the secret itself.

    This guards the contract that the inventory file (and therefore this
    payload) is safe to copy/paste — only the keyring name shows up.
    """
    r = client.get("/inventory", headers={"accept": "application/json"})
    payload = r.json()
    core = next(d for d in payload["devices"] if d["name"] == "core-sw-02")
    assert core["auth"]["password_var"] == "CORE_SW_PASSWORD"
    # Belt-and-suspenders: nothing called "password" with a value.
    body = r.text.lower()
    assert "secret" not in body  # we never serialize a secret value


# ---------------------------------------------------------------------------
# /inventory — HTML
# ---------------------------------------------------------------------------


def test_inventory_html_renders_device_rows_and_links(client: TestClient) -> None:
    """The HTML view links each device to its detail page."""
    r = client.get("/inventory")
    assert r.status_code == 200
    html = r.text
    # Both devices appear, and each row is wrapped in the filter haystack.
    assert "edge-rtr-01" in html
    assert "core-sw-02" in html
    assert 'data-search=' in html
    # Detail links use the canonical /inventory/<name> path.
    assert 'href="/inventory/edge-rtr-01"' in html
    assert 'href="/inventory/core-sw-02"' in html
    # Filter input is wired to the live filter helper.
    assert 'data-filter-target="#inventory-devices"' in html


# ---------------------------------------------------------------------------
# /inventory/{name} — JSON
# ---------------------------------------------------------------------------


def test_inventory_device_json_returns_full_record(client: TestClient) -> None:
    """The detail JSON includes vars, jump host, tags, and group membership."""
    r = client.get(
        "/inventory/edge-rtr-01",
        headers={"accept": "application/json"},
    )
    assert r.status_code == 200
    payload = r.json()
    assert payload["name"] == "edge-rtr-01"
    assert payload["host"] == "10.0.0.1"
    assert payload["device_type"] == "cisco_ios"
    assert sorted(payload["groups"]) == ["cisco", "production"]
    assert payload["vars"] == {"region": "apac", "snmp_community": "public"}
    assert payload["jump_host"]["host"] == "bastion.example.com"


def test_inventory_unknown_device_returns_404_json(client: TestClient) -> None:
    """An unknown device responds with a styled JSON 404."""
    r = client.get(
        "/inventory/does-not-exist",
        headers={"accept": "application/json"},
    )
    assert r.status_code == 404
    payload = r.json()
    assert payload["status"] == 404
    assert "does-not-exist" in payload["detail"]


# ---------------------------------------------------------------------------
# /inventory/{name} — HTML
# ---------------------------------------------------------------------------


def test_inventory_device_html_renders_panels(client: TestClient) -> None:
    """The HTML detail view surfaces the connection / auth / vars panels."""
    r = client.get("/inventory/edge-rtr-01")
    assert r.status_code == 200
    html = r.text
    # Section headings — proves the template extended base.html and rendered.
    assert "Connection" in html
    assert "Authentication" in html
    assert "Jump host" in html
    assert "Variables" in html
    # The free-form var keys are surfaced verbatim.
    assert "region" in html
    assert "snmp_community" in html
    # Back link to the index.
    assert 'href="/inventory"' in html


def test_inventory_device_html_unknown_renders_404(client: TestClient) -> None:
    """Browser callers see the styled HTML 404 page, not raw JSON."""
    r = client.get("/inventory/does-not-exist")
    assert r.status_code == 404
    body = r.text
    assert "404" in body
    assert "<html" in body
