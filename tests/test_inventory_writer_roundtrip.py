"""Inventory saves keep the operator's comments and formatting."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from terminalhack.errors import InventoryError
from terminalhack.inventory import load_inventory
from terminalhack.inventory.writer import (
    apply_inventory_patch,
    load_inventory_document,
    preview_inventory_patch,
    save_inventory_document,
    upsert_defaults,
    upsert_device,
    upsert_group,
)

COMMENTED = """\
# Lab inventory - hand maintained, keep these notes!

defaults:
  port: 22               # standard SSH
  username: admin
  device_type: linux

groups:
  # --- core routers -------------------------------------------------
  core:
    vars:
      device_type: cisco_ios   # all IOS boxes
    auth:
      use_agent: true
    devices:
      # primary router, do not reboot during business hours
      - name: r1
        host: 10.0.0.1         # mgmt address
        tags: [core, prod]
      - name: r2
        host: 10.0.0.2
        tags: [core, prod]

  # Linux jump boxes
  servers:
    devices:
      - name: web1
        host: 192.168.1.10
        tags: [web]
"""

PRESERVED = [
    "# Lab inventory - hand maintained, keep these notes!",
    "port: 22               # standard SSH",
    "# --- core routers -------------------------------------------------",
    "device_type: cisco_ios   # all IOS boxes",
    "# primary router, do not reboot during business hours",
    "host: 10.0.0.1         # mgmt address",
    "# Linux jump boxes",
]


def _write(tmp_path: Path, text: str = COMMENTED) -> Path:
    path = tmp_path / "inventory.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _assert_preserved(text: str) -> None:
    for line in PRESERVED:
        assert line in text, f"lost: {line!r}\n---\n{text}"


def test_noop_save_is_byte_identical(tmp_path: Path) -> None:
    path = _write(tmp_path)
    upsert_defaults(path, {})
    assert path.read_text(encoding="utf-8") == COMMENTED


def test_upsert_defaults_keeps_comments(tmp_path: Path) -> None:
    path = _write(tmp_path)
    result = upsert_defaults(path, {"username": "netops", "auth": {"use_agent": True}})
    text = path.read_text(encoding="utf-8")
    _assert_preserved(text)
    assert "username: netops" in text
    assert result.backup_path.read_text(encoding="utf-8") == COMMENTED
    assert load_inventory(path).defaults.username == "netops"


def test_upsert_group_keeps_comments_and_flow_lists(tmp_path: Path) -> None:
    path = _write(tmp_path)
    upsert_group(path, "core", {"vars": {"site": "tokyo"}})
    upsert_group(path, "edge", {"children": ["core"], "vars": {"device_type": "linux"}})
    text = path.read_text(encoding="utf-8")
    _assert_preserved(text)
    assert "tags: [core, prod]" in text
    assert "site: tokyo" in text
    assert "children: [core]" in text
    # Key order is untouched: core still comes before servers, edge appended.
    assert text.index("  core:") < text.index("  servers:") < text.index("  edge:")


def test_upsert_device_update_keeps_device_comments_and_flow_style(tmp_path: Path) -> None:
    path = _write(tmp_path)
    upsert_device(path, "core", "r1", {"port": 2222, "tags": ["core", "prod", "apac"]})
    text = path.read_text(encoding="utf-8")
    _assert_preserved(text)
    assert "tags: [core, prod, apac]" in text
    assert "port: 2222" in text
    data = yaml.safe_load(text)
    device = data["groups"]["core"]["devices"][0]
    assert device == {
        "name": "r1",
        "host": "10.0.0.1",
        "tags": ["core", "prod", "apac"],
        "port": 2222,
    }


def test_upsert_device_create_keeps_comments(tmp_path: Path) -> None:
    path = _write(tmp_path)
    upsert_device(path, "servers", "web2", {"host": "192.168.1.11", "tags": ["web"]})
    text = path.read_text(encoding="utf-8")
    _assert_preserved(text)
    assert "  - name: web2\n        host: 192.168.1.11\n        tags: [web]\n" in text
    names = [d.name for d in load_inventory(path).devices]
    assert "web2" in names


def test_apply_inventory_patch_keeps_comments(tmp_path: Path) -> None:
    path = _write(tmp_path)
    preview = preview_inventory_patch(
        path, "core", {}, [{"name": "r3", "host": "10.0.0.3"}]
    )
    assert preview.created == ("r3",)
    assert path.read_text(encoding="utf-8") == COMMENTED  # preview writes nothing

    result = apply_inventory_patch(
        path,
        "core",
        {"vars": {"site": "osaka"}},
        [{"name": "r2", "port": 2200}, {"name": "r3", "host": "10.0.0.3"}],
    )
    text = path.read_text(encoding="utf-8")
    _assert_preserved(text)
    assert result.backup_path.read_text(encoding="utf-8") == COMMENTED
    data = yaml.safe_load(text)
    core = data["groups"]["core"]
    assert core["vars"] == {"device_type": "cisco_ios", "site": "osaka"}
    assert [d["name"] for d in core["devices"]] == ["r1", "r2", "r3"]
    assert core["devices"][1]["port"] == 2200


def test_save_inventory_document_keeps_comments_from_loaded_document(tmp_path: Path) -> None:
    path = _write(tmp_path)
    data = load_inventory_document(path)
    data["defaults"]["username"] = "ops"
    save_inventory_document(path, data)
    text = path.read_text(encoding="utf-8")
    _assert_preserved(text)
    assert "username: ops" in text


DUPLICATED = """\
# old block kept for reference
defaults:
  username: old-admin

groups:
  # legacy group, superseded below
  legacy:
    devices:
      - name: old1
        host: 10.1.1.1

# --- current config ---
defaults:
  username: admin   # live
groups:
  lab:
    devices:
      - name: lab1
        host: 127.0.0.1
        tags: [lab]
"""


def test_duplicate_top_level_keys_last_wins_like_pyyaml(tmp_path: Path) -> None:
    path = _write(tmp_path, DUPLICATED)
    data = load_inventory_document(path)
    assert data["defaults"]["username"] == "admin"
    assert list(data["groups"]) == ["lab"]

    upsert_defaults(path, {})
    assert path.read_text(encoding="utf-8") == DUPLICATED

    upsert_device(path, "lab", "lab2", {"host": "127.0.0.2"})
    text = path.read_text(encoding="utf-8")
    # The shadowed blocks are kept verbatim, still before the live ones.
    assert text.startswith(DUPLICATED.split("# --- current config ---")[0])
    assert "username: admin   # live" in text
    parsed = yaml.safe_load(text)
    assert [d["name"] for d in parsed["groups"]["lab"]["devices"]] == ["lab1", "lab2"]
    assert "legacy" not in parsed["groups"]


def test_invalid_change_still_rejected_without_writing(tmp_path: Path) -> None:
    path = _write(tmp_path)
    with pytest.raises(InventoryError):
        upsert_device(path, "core", "r9", {"host": "10.0.0.9", "device_type": "nope"})
    assert path.read_text(encoding="utf-8") == COMMENTED
    assert not list(tmp_path.glob("*.bak"))
