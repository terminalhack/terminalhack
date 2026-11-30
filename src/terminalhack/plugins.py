"""Plugin hooks: how add-on packages extend the free edition.

TerminalHack ships as a free core (CLI / TUI / Web SSH operations) and
optional add-on packages. An add-on registers itself under the
``terminalhack.plugins`` entry-point group::

    [project.entry-points."terminalhack.plugins"]
    pro = "terminalhack_pro.plugin:plugin"

The entry point resolves to a :class:`Plugin` instance (or a subclass of
it, which is instantiated). Every hook has a no-op default, so a plugin
only overrides what it adds. The core never imports add-on code directly;
it only calls the hooks below.

Setting ``TERMINALHACK_DISABLE_PLUGINS=1`` skips loading, which is how the
free edition is tested on a machine that also has the add-on installed.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from functools import lru_cache
from importlib.metadata import entry_points
from pathlib import Path
from typing import TYPE_CHECKING, Any

from terminalhack.utils.logging import get_logger

if TYPE_CHECKING:
    import typer
    from fastapi import FastAPI

    from terminalhack.exec.sinks import EventSink
    from terminalhack.inventory import Inventory

ENTRY_POINT_GROUP = "terminalhack.plugins"
DISABLE_ENV = "TERMINALHACK_DISABLE_PLUGINS"

_log = get_logger(__name__)


@dataclass(frozen=True)
class NavItem:
    """One entry in the web GUI's left navigation."""

    slug: str
    href: str
    label: str
    icon: str
    #: Insert after the core item with this slug ("" = at the end).
    after: str = ""


class Plugin:
    """Base class for add-ons. Override only the hooks you need."""

    #: Short identifier, e.g. ``"pro"``.
    name: str = "plugin"
    #: Human-readable edition label shown in the GUI footer.
    edition_label: str = ""

    def register_cli(self, app: typer.Typer) -> None:
        """Add commands / sub-apps to the ``thk`` CLI."""

    def web_template_dirs(self) -> Sequence[Path]:
        """Extra Jinja template directories (searched after the core's)."""
        return ()

    def register_web(self, app: FastAPI) -> None:
        """Include routers on the web app."""

    def nav_items(self) -> Sequence[NavItem]:
        """Extra items for the web GUI's left navigation."""
        return ()

    def base_includes(self) -> Sequence[str]:
        """Templates rendered at the end of every page's ``<body>``."""
        return ()

    def web_lifespan(self, app: FastAPI) -> AbstractAsyncContextManager[None] | None:
        """Background services that live as long as the web app."""
        return None

    def run_sinks(
        self, *, inventory: Inventory, data_root: Path, background: bool = True
    ) -> Sequence[EventSink]:
        """Extra event sinks for command runs (after the log sink)."""
        return ()


def _instantiate(obj: Any) -> Plugin | None:
    if isinstance(obj, type) and issubclass(obj, Plugin):
        return obj()
    if isinstance(obj, Plugin):
        return obj
    return None


@lru_cache(maxsize=1)
def _load_cached() -> tuple[Plugin, ...]:
    found: list[Plugin] = []
    for ep in entry_points(group=ENTRY_POINT_GROUP):
        try:
            plugin = _instantiate(ep.load())
        except Exception as exc:  # a broken add-on must not break the core
            _log.warning("plugin.load_failed", entry_point=ep.name, error=str(exc))
            continue
        if plugin is None:
            _log.warning("plugin.not_a_plugin", entry_point=ep.name)
            continue
        found.append(plugin)
    return tuple(sorted(found, key=lambda p: p.name))


def load_plugins() -> tuple[Plugin, ...]:
    """Installed add-ons, loaded once per process."""
    if os.environ.get(DISABLE_ENV) == "1":
        return ()
    return _load_cached()


def has_plugin(name: str) -> bool:
    return any(p.name == name for p in load_plugins())


def edition_label() -> str:
    labels = [p.edition_label for p in load_plugins() if p.edition_label]
    return " + ".join(labels) if labels else "Free"


def run_sinks(
    *, inventory: Inventory, data_root: Path, background: bool = True
) -> list[EventSink]:
    sinks: list[EventSink] = []
    for plugin in load_plugins():
        sinks.extend(
            plugin.run_sinks(inventory=inventory, data_root=data_root, background=background)
        )
    return sinks


def merged_nav(core: Sequence[NavItem], extra: Sequence[NavItem]) -> list[NavItem]:
    """Core items with plugin items inserted after their ``after`` slug."""
    items = list(core)
    # Slug each new item goes after; consecutive items with the same
    # ``after`` keep their declared order.
    last: dict[str, str] = {}
    for item in extra:
        anchor = last.get(item.after, item.after)
        idx = next((i for i, c in enumerate(items) if c.slug == anchor), None)
        if idx is None:
            items.append(item)
        else:
            items.insert(idx + 1, item)
        last[item.after] = item.slug
    return items


__all__ = [
    "DISABLE_ENV",
    "ENTRY_POINT_GROUP",
    "NavItem",
    "Plugin",
    "edition_label",
    "has_plugin",
    "load_plugins",
    "merged_nav",
    "run_sinks",
]
