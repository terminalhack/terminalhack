"""YAML inventory loader with defaults/group merging.

The on-disk format is:

.. code-block:: yaml

    defaults:
      port: 22
      username: admin
      device_type: linux

    groups:
      core-routers:
        vars:
          device_type: cisco_ios
        auth:
          key_path: ~/.ssh/id_rsa
        devices:
          - name: r1
            host: 10.0.0.1
          - name: r2
            host: 10.0.0.2
            tags: [production, apac]

      edge-servers:
        children: [core-routers]   # inherits all devices from another group
        vars:
          device_type: linux
        devices:
          - name: web1
            host: 192.168.1.10

The loader:

1. Parses YAML safely (``yaml.safe_load`` - never ``Loader=Loader``).
2. Merges defaults -> group vars -> device fields, with explicit precedence:
   *device-level always wins*.
3. Validates the result through Pydantic (:class:`Inventory`).
4. Resolves ``children:`` references into a flat device list per group while
   detecting cycles.

This module never opens network sockets and never reads credential material.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from terminalhack.errors import InventoryError
from terminalhack.inventory.models import (
    Device,
    DeviceAuth,
    Group,
    GroupSpec,
    Inventory,
    InventoryDefaults,
    JumpHost,
)

# Hard cap on YAML file size to bound memory use and slow down accidental DoS.
# A real inventory of 10k devices fits comfortably under 5 MB.
_MAX_YAML_BYTES = 16 * 1024 * 1024  # 16 MiB


def load_inventory(path: str | os.PathLike[str]) -> Inventory:
    """Load and resolve an inventory file.

    Raises :class:`InventoryError` for any I/O, parse, or validation failure.
    """
    p = Path(path).expanduser()
    if not p.is_file():
        raise InventoryError(f"inventory file not found: {p}")

    try:
        raw_bytes = p.read_bytes()
    except OSError as exc:
        raise InventoryError(f"cannot read inventory {p}: {exc}") from exc

    if len(raw_bytes) > _MAX_YAML_BYTES:
        raise InventoryError(
            f"inventory {p} exceeds {_MAX_YAML_BYTES} bytes; refusing to parse"
        )

    try:
        # safe_load: refuses arbitrary Python tag execution. Never use yaml.load.
        data = yaml.safe_load(raw_bytes.decode("utf-8"))
    except yaml.YAMLError as exc:
        raise InventoryError(f"YAML parse error in {p}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise InventoryError(f"inventory {p} is not valid UTF-8: {exc}") from exc

    if data is None:
        raise InventoryError(f"inventory {p} is empty")
    if not isinstance(data, dict):
        raise InventoryError(
            f"inventory {p} must be a mapping at the top level (got {type(data).__name__})"
        )

    return _build_inventory(data, source=str(p))


def load_inventory_from_str(text: str, *, source: str = "<string>") -> Inventory:
    """Parse an inventory from an in-memory YAML string. Used by tests."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise InventoryError(f"YAML parse error in {source}: {exc}") from exc
    if data is None:
        raise InventoryError(f"inventory {source} is empty")
    if not isinstance(data, dict):
        raise InventoryError(
            f"inventory {source} must be a mapping at the top level (got {type(data).__name__})"
        )
    return _build_inventory(data, source=source)


# ---------------------------------------------------------------------------
# Internal: defaults/group merging and resolution.
# ---------------------------------------------------------------------------

_ALLOWED_TOP_LEVEL = {"defaults", "groups"}


def _build_inventory(data: dict[str, Any], *, source: str) -> Inventory:
    extra = set(data.keys()) - _ALLOWED_TOP_LEVEL
    if extra:
        raise InventoryError(
            f"unknown top-level keys in {source}: {sorted(extra)}; "
            f"allowed: {sorted(_ALLOWED_TOP_LEVEL)}"
        )

    defaults_raw = data.get("defaults") or {}
    if not isinstance(defaults_raw, dict):
        raise InventoryError(f"'defaults' must be a mapping in {source}")
    try:
        defaults = InventoryDefaults.model_validate(defaults_raw)
    except ValidationError as exc:
        raise InventoryError(f"invalid 'defaults' in {source}: {exc}") from exc

    groups_raw = data.get("groups") or {}
    if not isinstance(groups_raw, dict):
        raise InventoryError(f"'groups' must be a mapping of name -> group in {source}")

    # First pass: parse each group's raw spec.
    raw_specs: dict[str, GroupSpec] = {}
    for name, spec_raw in groups_raw.items():
        if not isinstance(name, str):
            raise InventoryError(f"group key must be a string, got {name!r} in {source}")
        if spec_raw is None:
            spec_raw = {}
        if not isinstance(spec_raw, dict):
            raise InventoryError(
                f"group {name!r} must be a mapping in {source} (got {type(spec_raw).__name__})"
            )
        try:
            raw_specs[name] = GroupSpec.model_validate(spec_raw)
        except ValidationError as exc:
            raise InventoryError(f"invalid group {name!r} in {source}: {exc}") from exc

    # Second pass: detect cycles in 'children:' references.
    _detect_cycles(raw_specs, source=source)

    # Third pass: resolve devices for each group (with inheritance).
    resolved_groups: dict[str, Group] = {}
    all_devices: dict[str, Device] = {}
    for name in raw_specs:
        group = _resolve_group(name, raw_specs, defaults, resolved_groups, source=source)
        resolved_groups[name] = group
        for d in group.devices:
            existing = all_devices.get(d.name)
            if existing is not None and existing != d:
                raise InventoryError(
                    f"device {d.name!r} is defined inconsistently across groups in {source}"
                )
            all_devices[d.name] = d

    inventory_args = {
        "defaults": defaults,
        "devices": tuple(all_devices.values()),
        "groups": tuple(resolved_groups.values()),
    }
    try:
        return Inventory.model_validate(inventory_args)
    except ValidationError as exc:
        raise InventoryError(f"invalid inventory in {source}: {exc}") from exc


def _detect_cycles(specs: dict[str, GroupSpec], *, source: str) -> None:
    """DFS-based cycle detection across group ``children`` edges."""
    WHITE, GREY, BLACK = 0, 1, 2
    colour: dict[str, int] = {name: WHITE for name in specs}

    def visit(node: str, stack: list[str]) -> None:
        if colour[node] == GREY:
            cycle = [*stack[stack.index(node):], node]
            raise InventoryError(
                f"group inheritance cycle in {source}: {' -> '.join(cycle)}"
            )
        if colour[node] == BLACK:
            return
        colour[node] = GREY
        stack.append(node)
        for child in specs[node].children:
            if child not in specs:
                raise InventoryError(
                    f"group {node!r} references unknown child group {child!r} in {source}"
                )
            visit(child, stack)
        stack.pop()
        colour[node] = BLACK

    for name in specs:
        if colour[name] == WHITE:
            visit(name, [])


def _resolve_group(
    name: str,
    raw_specs: dict[str, GroupSpec],
    defaults: InventoryDefaults,
    resolved: dict[str, Group],
    *,
    source: str,
) -> Group:
    """Recursively resolve a group's effective device list and vars."""
    if name in resolved:
        return resolved[name]

    spec = raw_specs[name]

    # Resolve children first so we can flatten their devices in.
    inherited: list[Device] = []
    for child_name in spec.children:
        child_group = _resolve_group(child_name, raw_specs, defaults, resolved, source=source)
        inherited.extend(child_group.devices)

    # Merge effective vars: defaults -> child vars -> our vars.
    effective_vars: dict[str, Any] = {}
    # Defaults' device_type/port/username are not in `vars`; they're top-level
    # device fields. Group-level `vars` is a free-form bag.
    for child_name in spec.children:
        effective_vars.update(raw_specs[child_name].vars)
    effective_vars.update(spec.vars)

    # Build this group's own devices.
    own_devices: list[Device] = []
    for dev_raw in spec.devices:
        if not isinstance(dev_raw, dict):
            raise InventoryError(
                f"device entry in group {name!r} must be a mapping, got {type(dev_raw).__name__}"
            )
        own_devices.append(_merge_device(dev_raw, defaults, spec, source=source))

    # Combine, deduplicating by device name (own wins over inherited).
    own_names = {d.name for d in own_devices}
    combined = [*own_devices, *(d for d in inherited if d.name not in own_names)]

    return Group(name=name, devices=tuple(combined), vars=effective_vars)


def _merge_device(
    dev_raw: dict[str, Any],
    defaults: InventoryDefaults,
    group_spec: GroupSpec,
    *,
    source: str,
) -> Device:
    """Apply default/group fallbacks and validate the resulting Device."""
    if "name" not in dev_raw or "host" not in dev_raw:
        raise InventoryError(
            f"device entry in {source} must have at least 'name' and 'host': {dev_raw!r}"
        )

    merged: dict[str, Any] = {
        "port": defaults.port,
        "username": defaults.username,
        "device_type": defaults.device_type,
        "tags": (),
        "vars": {},
    }

    # Group-level overrides for whichever fields it sets.
    if "device_type" in group_spec.vars:
        merged["device_type"] = group_spec.vars["device_type"]
    if "port" in group_spec.vars:
        merged["port"] = group_spec.vars["port"]
    if "username" in group_spec.vars:
        merged["username"] = group_spec.vars["username"]

    # Group-level free-form vars become a *base* for the device's vars.
    base_vars = {
        k: v
        for k, v in group_spec.vars.items()
        if k not in {"device_type", "port", "username"}
    }
    merged["vars"] = base_vars

    # Auth and jump host: device value > group value > defaults.
    auth_payload = _merge_auth(defaults.auth, group_spec.auth, dev_raw.get("auth"))
    jump_host = _resolve_jump_host(defaults.jump_host, group_spec.jump_host, dev_raw.get("jump_host"))

    # Device-level fields take final precedence.
    for key in ("name", "host", "port", "username", "device_type"):
        if key in dev_raw:
            merged[key] = dev_raw[key]
    if jump_host is not None and jump_host.mode == "vmanage" and "port" not in dev_raw:
        merged["port"] = jump_host.edge_port
    if "tags" in dev_raw:
        merged["tags"] = tuple(dev_raw["tags"])
    if "vars" in dev_raw:
        if not isinstance(dev_raw["vars"], dict):
            raise InventoryError(
                f"device {dev_raw.get('name')!r} 'vars' must be a mapping in {source}"
            )
        # Device vars override group vars on conflict.
        merged_vars = {**base_vars, **dev_raw["vars"]}
        merged["vars"] = merged_vars

    merged["auth"] = auth_payload
    if jump_host is not None:
        merged["jump_host"] = jump_host

    # Reject unknown fields explicitly so typos don't go silent.
    known = {"name", "host", "port", "username", "device_type", "tags", "auth", "jump_host", "vars"}
    extra_keys = set(dev_raw.keys()) - known
    if extra_keys:
        raise InventoryError(
            f"device {dev_raw.get('name')!r} has unknown fields in {source}: {sorted(extra_keys)}"
        )

    try:
        return Device.model_validate(merged)
    except ValidationError as exc:
        raise InventoryError(
            f"invalid device {dev_raw.get('name')!r} in {source}: {exc}"
        ) from exc


def _merge_auth(
    default_auth: DeviceAuth,
    group_auth: DeviceAuth | None,
    device_auth_raw: Any,
) -> DeviceAuth:
    base = default_auth.model_dump()
    if group_auth is not None:
        for k, v in group_auth.model_dump().items():
            if v is not None and v != DeviceAuth.model_fields[k].default:
                base[k] = v
    if device_auth_raw is not None:
        if not isinstance(device_auth_raw, dict):
            raise InventoryError(
                f"'auth' must be a mapping, got {type(device_auth_raw).__name__}"
            )
        try:
            dev_auth = DeviceAuth.model_validate(device_auth_raw)
        except ValidationError as exc:
            raise InventoryError(f"invalid 'auth': {exc}") from exc
        for k, v in dev_auth.model_dump().items():
            if v is not None and v != DeviceAuth.model_fields[k].default:
                base[k] = v
    return DeviceAuth.model_validate(base)


def _resolve_jump_host(
    default_jh: JumpHost | None,
    group_jh: JumpHost | None,
    device_jh_raw: Any,
) -> JumpHost | None:
    if device_jh_raw is not None:
        if not isinstance(device_jh_raw, dict):
            raise InventoryError(
                f"'jump_host' must be a mapping, got {type(device_jh_raw).__name__}"
            )
        try:
            return JumpHost.model_validate(device_jh_raw)
        except ValidationError as exc:
            raise InventoryError(f"invalid 'jump_host': {exc}") from exc
    if group_jh is not None:
        return group_jh
    return default_jh
