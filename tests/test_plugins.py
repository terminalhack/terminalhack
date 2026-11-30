"""The free core runs without add-ons and picks them up through plugin hooks."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from terminalhack import plugins
from terminalhack.inventory.models import Inventory
from terminalhack.plugins import NavItem, Plugin, merged_nav
from terminalhack.web.app import CORE_NAV, create_app
from terminalhack.web.state import AppState


def _state(tmp_path: Path) -> AppState:
    return AppState(
        inventory=Inventory(devices=(), groups=()),
        inventory_path=tmp_path / "inventory.yaml",
        sessions_dir=tmp_path / "sessions",
        index_db_path=tmp_path / "index.sqlite3",
        token=None,
        bind_host="127.0.0.1",
        bind_port=8000,
    )


class _Extra(Plugin):
    name = "extra"
    edition_label = "Extra"

    def register_web(self, app: FastAPI) -> None:
        router = APIRouter()

        @router.get("/extra")
        def _extra() -> dict[str, str]:
            return {"ok": "yes"}

        app.include_router(router)

    def nav_items(self) -> list[NavItem]:
        return [NavItem("extra", "/extra", "Extra page", "+", after="home")]


def test_free_edition_has_no_pro_pages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(plugins.DISABLE_ENV, "1")
    with TestClient(create_app(_state(tmp_path))) as client:
        page = client.get("/")
        assert page.status_code == 200
        assert 'data-nav-link="board"' not in page.text
        assert "AI 連携は Pro" in page.text and "Free" in page.text
        assert client.get("/board").status_code == 404
        assert client.get("/inventory").status_code == 200
        assert "/publish/" not in page.text


def test_plugin_adds_routes_nav_and_edition(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(plugins, "load_plugins", lambda: (_Extra(),))
    monkeypatch.setattr("terminalhack.web.app.load_plugins", lambda: (_Extra(),))
    monkeypatch.setattr("terminalhack.web.app.edition_label", lambda: "Extra")
    with TestClient(create_app(_state(tmp_path))) as client:
        assert client.get("/extra").json() == {"ok": "yes"}
        page = client.get("/").text
        assert page.index('data-nav-link="home"') < page.index('data-nav-link="extra"')
        assert page.index('data-nav-link="extra"') < page.index('data-nav-link="inventory"')
        assert "AI 連携は Pro" in page


def test_merged_nav_keeps_declared_order() -> None:
    extra = [NavItem("a", "/a", "A", "", after="home"), NavItem("b", "/b", "B", "", after="home")]
    slugs = [i.slug for i in merged_nav(CORE_NAV, extra)]
    assert slugs[:3] == ["home", "a", "b"]
    assert [i.slug for i in merged_nav(CORE_NAV, [NavItem("z", "/z", "Z", "")])][-1] == "z"


def test_broken_plugin_does_not_break_core(monkeypatch: pytest.MonkeyPatch) -> None:
    class _EP:
        name = "broken"

        def load(self) -> object:
            raise ImportError("boom")

    plugins._load_cached.cache_clear()
    monkeypatch.setattr(plugins, "entry_points", lambda group: [_EP()])
    try:
        assert plugins.load_plugins() == ()
        assert plugins.edition_label() == "Free"
    finally:
        plugins._load_cached.cache_clear()
