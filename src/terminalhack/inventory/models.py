"""Inventory data model.

The inventory is the single source of truth for which devices exist and how
to reach them. It is intentionally declarative (no behaviour) and validated
strictly with Pydantic so user errors are surfaced at load time rather than
mid-execution.

Key concepts:

* :class:`Device` - a single SSH endpoint with auth hints and free-form vars.
* :class:`Group` - a named bag of devices that share variables (e.g. device
  type, credentials, jump host).
* :class:`Inventory` - the resolved, flattened view: every device knows its
  effective variables after defaults/group merging, and every group knows
  which devices belong to it.

Hostnames and IP addresses are validated. Authentication secrets are NEVER
stored in the inventory itself - the inventory only references credential
identifiers (e.g. ``password_var: VAULT_KEY``) which are resolved later by
the auth layer.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DeviceType = Literal[
    "linux",
    "cisco_ios",
    "cisco_nxos",
    "cisco_xr",
    "juniper_junos",
    "arista_eos",
    "generic",
]
JumpHostMode = Literal["ssh", "vmanage"]

# RFC 1123 hostname (loosely): each label up to 63 chars, total up to 253.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


class JumpHost(BaseModel):
    """SSH jump host (bastion) used to reach a device that is not directly routable.

    The credential for the jump host follows the same resolution rules as any
    other device, so ``password_var`` / ``key_path`` apply here too.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    host: str
    port: int = Field(default=22, ge=1, le=65535)
    username: str
    mode: JumpHostMode = Field(
        default="ssh",
        description="Connection mode: standard SSH bastion or Cisco SD-WAN vManage.",
    )
    key_path: str | None = None
    password_var: str | None = Field(
        default=None,
        description="Identifier looked up in the OS keyring for the jump host password.",
    )
    password: str | None = Field(
        default=None,
        description="Plaintext password for the jump host.",
    )
    edge_port: int = Field(
        default=830,
        ge=1,
        le=65535,
        description="Target edge SSH port used when mode='vmanage'.",
    )
    shell_command: str = Field(
        default="shell",
        description="Interactive command sent after connecting to a vManage-reached edge.",
    )
    terminal_setup_command: str = Field(
        default="terminal length 0",
        description="Command sent before user commands in vManage mode.",
    )

    @field_validator("host")
    @classmethod
    def _validate_host(cls, v: str) -> str:
        return _validate_host_string(v)

    @field_validator("shell_command", "terminal_setup_command")
    @classmethod
    def _validate_single_line_command(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("command must not be empty")
        if "\n" in v or "\r" in v:
            raise ValueError("command must be a single line")
        return v


class DeviceAuth(BaseModel):
    """Authentication hints for a single device.

    All fields are optional: at execution time the auth layer walks an
    explicit precedence (key path > SSH agent > keyring password > prompt).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    key_path: str | None = Field(
        default=None,
        description="Path to a private key file. Tilde-expansion is applied at use time.",
    )
    password_var: str | None = Field(
        default=None,
        description="Keyring identifier for the device password. Never the password itself.",
    )
    password: str | None = Field(
        default=None,
        description="Plaintext password for the device.",
    )
    use_agent: bool = Field(
        default=True,
        description="Whether to attempt SSH agent authentication.",
    )
    enable_password_var: str | None = Field(
        default=None,
        description="Keyring identifier for Cisco-style 'enable' secret.",
    )


class Device(BaseModel):
    """A single SSH-reachable device."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(
        ...,
        description="Unique, human-friendly identifier within the inventory.",
    )
    host: str = Field(..., description="Hostname or IP address.")
    port: int = Field(default=22, ge=1, le=65535)
    username: str | None = Field(
        default=None,
        description="SSH username. Falls back to the group/default value if unset.",
    )
    device_type: DeviceType = Field(
        default="generic",
        description="Hint used by parsers, prompt detection, and command guardrails.",
    )
    tags: tuple[str, ...] = Field(
        default_factory=tuple,
        description="Free-form labels for filtering (e.g. 'production', 'apac').",
    )
    auth: DeviceAuth = Field(default_factory=DeviceAuth)
    jump_host: JumpHost | None = None
    vars: dict[str, Any] = Field(
        default_factory=dict,
        description="Free-form variables made available to playbook templates.",
    )

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        if not _NAME_RE.match(v):
            raise ValueError(
                f"invalid device name {v!r}: must match {_NAME_RE.pattern} "
                "(letters, digits, underscore, dot, hyphen; 1-64 chars)"
            )
        return v

    @field_validator("host")
    @classmethod
    def _validate_host(cls, v: str) -> str:
        return _validate_host_string(v)

    @field_validator("tags")
    @classmethod
    def _validate_tags(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for tag in v:
            if not _NAME_RE.match(tag):
                raise ValueError(
                    f"invalid tag {tag!r}: must match {_NAME_RE.pattern}"
                )
        # Stable, deduplicated order.
        return tuple(sorted(set(v)))


class GroupSpec(BaseModel):
    """Raw group declaration from YAML.

    Differs from the runtime :class:`Group` in that it carries a list of
    *device specifications* that have not yet been merged with defaults.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    vars: dict[str, Any] = Field(default_factory=dict)
    auth: DeviceAuth | None = None
    jump_host: JumpHost | None = None
    devices: list[dict[str, Any]] = Field(default_factory=list)
    children: list[str] = Field(
        default_factory=list,
        description="Names of other groups whose devices are inherited.",
    )


class Group(BaseModel):
    """A named, resolved group of devices."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    devices: tuple[Device, ...]
    vars: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        if not _NAME_RE.match(v):
            raise ValueError(f"invalid group name {v!r}: must match {_NAME_RE.pattern}")
        return v


class InventoryDefaults(BaseModel):
    """Top-level defaults applied to every device unless overridden."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    port: int = Field(default=22, ge=1, le=65535)
    username: str | None = None
    device_type: DeviceType = "generic"
    auth: DeviceAuth = Field(default_factory=DeviceAuth)
    jump_host: JumpHost | None = None


class Inventory(BaseModel):
    """The resolved, ready-to-use inventory."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    defaults: InventoryDefaults = Field(default_factory=InventoryDefaults)
    devices: tuple[Device, ...]
    groups: tuple[Group, ...]

    @model_validator(mode="after")
    def _check_unique_names(self) -> Inventory:
        device_names = [d.name for d in self.devices]
        if len(device_names) != len(set(device_names)):
            seen: set[str] = set()
            dupes = sorted({n for n in device_names if n in seen or seen.add(n)})  # type: ignore[func-returns-value]
            raise ValueError(f"duplicate device names: {dupes}")
        group_names = [g.name for g in self.groups]
        if len(group_names) != len(set(group_names)):
            seen2: set[str] = set()
            dupes2 = sorted({n for n in group_names if n in seen2 or seen2.add(n)})  # type: ignore[func-returns-value]
            raise ValueError(f"duplicate group names: {dupes2}")
        return self

    # Lookup helpers ------------------------------------------------------
    def device(self, name: str) -> Device:
        """Return the device with ``name`` or raise :class:`KeyError`."""
        for d in self.devices:
            if d.name == name:
                return d
        raise KeyError(f"no device named {name!r}")

    def group(self, name: str) -> Group:
        """Return the group with ``name`` or raise :class:`KeyError`."""
        for g in self.groups:
            if g.name == name:
                return g
        raise KeyError(f"no group named {name!r}")


def _validate_host_string(v: str) -> str:
    """Accept either an IPv4/IPv6 address or an RFC-1123 hostname."""
    v = v.strip()
    if not v:
        raise ValueError("host must not be empty")
    # Try IP address first.
    try:
        ipaddress.ip_address(v)
        return v
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(v):
        raise ValueError(
            f"invalid host {v!r}: must be an IP address or RFC-1123 hostname"
        )
    return v
