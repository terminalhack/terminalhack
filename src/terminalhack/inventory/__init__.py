"""Inventory subsystem: declarative device model + YAML loader + selector DSL."""

from __future__ import annotations

from terminalhack.inventory.filter import select_devices
from terminalhack.inventory.loader import load_inventory, load_inventory_from_str
from terminalhack.inventory.models import (
    Device,
    DeviceAuth,
    DeviceType,
    Group,
    Inventory,
    InventoryDefaults,
    JumpHost,
    JumpHostMode,
)

__all__ = [
    "Device",
    "DeviceAuth",
    "DeviceType",
    "Group",
    "Inventory",
    "InventoryDefaults",
    "JumpHost",
    "JumpHostMode",
    "load_inventory",
    "load_inventory_from_str",
    "select_devices",
]
