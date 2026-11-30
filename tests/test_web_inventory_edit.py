"""Inventory editor route tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from fastapi.testclient import TestClient

from terminalhack.errors import InventoryError
from terminalhack.inventory import load_inventory
from terminalhack.inventory.writer import upsert_device
from terminalhack.web.app import create_app
from terminalhack.web.state import AppState


def _write_inventory(tmp_path: Path) -> Path:
    payload: dict[str, Any] = {
        "defaults": {"port": 22, "username": "admin", "device_type": "linux"},
        "groups": {
            "edge": {
                "vars": {"device_type": "cisco_ios", "site": "tokyo"},
                "devices": [
                    {
                        "name": "edge-r1",
                        "host": "192.0.2.10",
                        "tags": ["router", "tokyo"],
                    }
                ],
            }
        },
    }
    path = tmp_path / "inventory.yaml"
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return path


def _make_state(inventory_path: Path, tmp_path: Path) -> AppState:
    return AppState(
        inventory=load_inventory(inventory_path),
        inventory_path=inventory_path,
        sessions_dir=tmp_path / "sessions",
        index_db_path=tmp_path / "index.sqlite3",
        token=None,
        bind_host="127.0.0.1",
        bind_port=8000,
    )


def _client(inventory_path: Path, tmp_path: Path) -> TestClient:
    return TestClient(create_app(_make_state(inventory_path, tmp_path)))


def _backups(path: Path) -> list[Path]:
    return sorted(path.parent.glob(f"{path.name}.*.bak"))


def test_inventory_edit_html_renders_current_inventory(tmp_path: Path) -> None:
    inventory_path = _write_inventory(tmp_path)

    with _client(inventory_path, tmp_path) as client:
        response = client.get("/inventory/edit")

    assert response.status_code == 200
    html = response.text
    assert "Editing inventory" in html
    assert "edge" in html
    assert "edge-r1" in html
    assert "Password keyring identifier" in html
    assert "/inventory/export" in html
    assert "/inventory/import" in html
    assert 'type="password"' in html
    assert 'name="value"' not in html


def test_inventory_export_downloads_current_yaml(tmp_path: Path) -> None:
    inventory_path = _write_inventory(tmp_path)
    expected = inventory_path.read_bytes()

    with _client(inventory_path, tmp_path) as client:
        response = client.get("/inventory/export")

    assert response.status_code == 200
    assert response.content == expected
    assert response.headers["content-type"].startswith("application/x-yaml")
    assert "attachment" in response.headers["content-disposition"]
    assert "inventory.yaml" in response.headers["content-disposition"]


def test_inventory_import_valid_yaml_creates_backup_and_refreshes_state(
    tmp_path: Path,
) -> None:
    inventory_path = _write_inventory(tmp_path)
    imported = b"""
defaults:
  port: 22
  username: imported-user
  device_type: linux
groups:
  imported:
    devices:
      - name: imported-01
        host: 203.0.113.10
        tags: [imported, linux]
"""

    with _client(inventory_path, tmp_path) as client:
        response = client.post(
            "/inventory/import",
            files={"file": ("imported.yaml", imported, "application/x-yaml")},
            follow_redirects=False,
        )
        inventory = client.get("/inventory", headers={"accept": "application/json"})
        run_page = client.get("/run")

    assert response.status_code == 303
    assert response.headers["location"].startswith("/inventory?msg=")
    assert inventory_path.read_bytes() == imported
    assert len(_backups(inventory_path)) == 1
    payload = inventory.json()
    assert [device["name"] for device in payload["devices"]] == ["imported-01"]
    assert payload["devices"][0]["username"] == "imported-user"
    assert "imported-01" in run_page.text


def test_inventory_import_invalid_yaml_does_not_write_or_backup(
    tmp_path: Path,
) -> None:
    inventory_path = _write_inventory(tmp_path)
    before = inventory_path.read_text(encoding="utf-8")

    with _client(inventory_path, tmp_path) as client:
        response = client.post(
            "/inventory/import",
            files={
                "file": (
                    "invalid.yaml",
                    b"groups:\n  bad:\n    devices:\n      - name: nope\n        host: not a host!\n",
                    "application/x-yaml",
                )
            },
        )

    assert response.status_code == 200
    assert "invalid host" in response.text
    assert inventory_path.read_text(encoding="utf-8") == before
    assert _backups(inventory_path) == []


def test_inventory_import_rejects_non_yaml_extension(tmp_path: Path) -> None:
    inventory_path = _write_inventory(tmp_path)
    before = inventory_path.read_text(encoding="utf-8")

    with _client(inventory_path, tmp_path) as client:
        response = client.post(
            "/inventory/import",
            files={"file": ("inventory.txt", b"groups: {}\n", "text/plain")},
        )

    assert response.status_code == 200
    assert "must be a .yaml or .yml file" in response.text
    assert inventory_path.read_text(encoding="utf-8") == before
    assert _backups(inventory_path) == []


def test_inventory_defaults_save_creates_backup_and_refreshes_state(
    tmp_path: Path,
) -> None:
    inventory_path = _write_inventory(tmp_path)

    with _client(inventory_path, tmp_path) as client:
        response = client.post(
            "/inventory/defaults",
            data={"username": "netops", "device_type": "linux"},
            follow_redirects=False,
        )
        refreshed = client.get("/inventory", headers={"accept": "application/json"})

    assert response.status_code == 303
    assert response.headers["location"].startswith("/inventory?msg=")
    assert len(_backups(inventory_path)) == 1
    payload = refreshed.json()
    edge = next(device for device in payload["devices"] if device["name"] == "edge-r1")
    assert edge["username"] == "netops"


def test_inventory_group_save_writes_yaml_and_creates_backup(tmp_path: Path) -> None:
    inventory_path = _write_inventory(tmp_path)

    with _client(inventory_path, tmp_path) as client:
        response = client.post(
            "/inventory/groups",
            data={
                "name": "lab",
                "device_type": "linux",
                "vars_text": "env=lab\nsite=sjc",
            },
            follow_redirects=False,
        )
        refreshed = client.get("/inventory", headers={"accept": "application/json"})

    assert response.status_code == 303
    assert len(_backups(inventory_path)) == 1
    group_names = {group["name"] for group in refreshed.json()["groups"]}
    assert "lab" in group_names
    raw = yaml.safe_load(inventory_path.read_text(encoding="utf-8"))
    assert raw["groups"]["lab"]["vars"] == {
        "device_type": "linux",
        "env": "lab",
        "site": "sjc",
    }


def test_inventory_device_save_updates_run_selector_data(tmp_path: Path) -> None:
    inventory_path = _write_inventory(tmp_path)

    with _client(inventory_path, tmp_path) as client:
        response = client.post(
            "/inventory/devices",
            data={
                "group": "edge",
                "name": "edge-r2",
                "host": "192.0.2.11",
                "device_type": "cisco_ios",
                "tags": "router,tokyo,critical",
                "auth_password_var": "EDGE_ROUTER_PWD",
            },
            follow_redirects=False,
        )
        inventory = client.get("/inventory", headers={"accept": "application/json"})
        run_page = client.get("/run")

    assert response.status_code == 303
    assert len(_backups(inventory_path)) == 1
    payload = inventory.json()
    edge_r2 = next(device for device in payload["devices"] if device["name"] == "edge-r2")
    assert edge_r2["auth"]["password_var"] == "EDGE_ROUTER_PWD"
    assert "edge-r2" in run_page.text

    raw = inventory_path.read_text(encoding="utf-8")
    assert "password_var: EDGE_ROUTER_PWD" in raw
    assert "password: " not in raw


def test_inventory_group_save_round_trips_vmanage_jump_host(tmp_path: Path) -> None:
    inventory_path = _write_inventory(tmp_path)

    with _client(inventory_path, tmp_path) as client:
        response = client.post(
            "/inventory/groups",
            data={
                "name": "edge",
                "jump_host_host": "vmanage.example.com",
                "jump_host_port": "22",
                "jump_host_username": "vmanage-admin",
                "jump_host_mode": "vmanage",
                "jump_host_password_var": "VMANAGE_PASSWORD",
                "jump_host_edge_port": "830",
                "jump_host_shell_command": "shell",
                "jump_host_terminal_setup_command": "terminal length 0",
            },
            follow_redirects=False,
        )
        inventory = client.get("/inventory", headers={"accept": "application/json"})
        detail = client.get(
            "/inventory/edge-r1",
            headers={"accept": "application/json"},
        )
        editor = client.get("/inventory/edit")

    assert response.status_code == 303
    payload = inventory.json()
    edge = next(device for device in payload["devices"] if device["name"] == "edge-r1")
    assert edge["port"] == 830
    assert edge["jump_host"]["mode"] == "vmanage"
    assert edge["jump_host"]["edge_port"] == 830
    assert detail.json()["jump_host"]["terminal_setup_command"] == "terminal length 0"
    assert "vmanage" in editor.text

    raw = yaml.safe_load(inventory_path.read_text(encoding="utf-8"))
    jump_host = raw["groups"]["edge"]["jump_host"]
    assert jump_host["mode"] == "vmanage"
    assert jump_host["password_var"] == "VMANAGE_PASSWORD"
    assert "password:" not in inventory_path.read_text(encoding="utf-8")


def test_inventory_invalid_device_does_not_write_or_backup(tmp_path: Path) -> None:
    inventory_path = _write_inventory(tmp_path)
    before = inventory_path.read_text(encoding="utf-8")

    with _client(inventory_path, tmp_path) as client:
        response = client.post(
            "/inventory/devices",
            data={"group": "edge", "name": "bad-device", "host": "not a host!"},
        )

    assert response.status_code == 200
    assert "invalid host" in response.text
    assert inventory_path.read_text(encoding="utf-8") == before
    assert _backups(inventory_path) == []


def test_inventory_writer_validates_before_backup(tmp_path: Path) -> None:
    inventory_path = _write_inventory(tmp_path)
    before = inventory_path.read_text(encoding="utf-8")

    try:
        upsert_device(
            inventory_path,
            "edge",
            "bad-device",
            {"host": "not a host!"},
        )
    except InventoryError as exc:
        assert "invalid host" in str(exc)
    else:  # pragma: no cover - defensive assertion branch
        raise AssertionError("invalid device unexpectedly saved")

    assert inventory_path.read_text(encoding="utf-8") == before
    assert _backups(inventory_path) == []
