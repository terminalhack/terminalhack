"""Selector DSL tests.

The selector parser is shared by CLI, TUI, and Web Run, so small grammar
changes belong here rather than in route-specific tests.
"""

from __future__ import annotations

import pytest

from terminalhack.errors import InventoryError
from terminalhack.inventory.filter import select_devices
from terminalhack.inventory.models import Device, Inventory


def _inventory() -> Inventory:
    return Inventory(
        devices=(
            Device(
                name="C8375-E-G2-1",
                host="127.0.0.1",
                tags=("sdwan", "c8375"),
            ),
            Device(
                name="C8375-E-G2-2",
                host="127.0.0.2",
                tags=("sdwan", "c8375"),
            ),
            Device(
                name="C8475-G2-1",
                host="127.0.0.3",
                tags=("sdwan", "c8475"),
            ),
            Device(
                name="linux-1",
                host="127.0.0.4",
                tags=("server",),
            ),
        ),
        groups=(),
    )


def test_selector_accepts_space_separated_tag_with_device_exclusions() -> None:
    """Operators can type the Web selector as ``t:sdwan !device !device``."""
    selected = select_devices(
        _inventory(),
        "t:sdwan !C8375-E-G2-1 !C8375-E-G2-2",
    )

    assert [device.name for device in selected] == ["C8475-G2-1"]


def test_selector_still_accepts_comma_separated_terms() -> None:
    """The original comma-separated DSL remains valid."""
    selected = select_devices(
        _inventory(),
        "t:sdwan,!C8375-E-G2-1,!C8375-E-G2-2",
    )

    assert [device.name for device in selected] == ["C8475-G2-1"]


def test_selector_rejects_repeated_separators() -> None:
    """Accidental empty terms should still produce a helpful error."""
    with pytest.raises(InventoryError, match="empty term"):
        select_devices(_inventory(), "t:sdwan,,!C8375-E-G2-1")


def test_empty_positive_match_does_not_default_to_all() -> None:
    """Only exclusion-only selectors should use all devices as the base set."""
    selected = select_devices(_inventory(), "t:no-such-tag")

    assert selected == ()
