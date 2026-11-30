"""Jump host (bastion) tunnel management.

When a target device is only reachable via a bastion, we open an SSH
connection to the bastion and tunnel traffic through it. Standard SSH bastions
are shared across devices using the same endpoint. vManage jump hosts are
cached per target device because their downstream shell workflow is
device-specific.
"""

from __future__ import annotations

import asyncio
from typing import Any

import asyncssh

from terminalhack.auth.credentials import CredentialResolver, ResolvedCredential
from terminalhack.errors import AuthenticationError
from terminalhack.errors import ConnectionError as TerminalhackConnectionError
from terminalhack.inventory.models import Device, JumpHost
from terminalhack.utils.logging import get_logger

_log = get_logger(__name__)
_TunnelKey = tuple[str, str, int, str, str]


class JumpHostManager:
    """Maintains a per-jump-host SSH connection cache.

    Jump host objects are deduplicated by (host, port, username) so two
    devices that share the same bastion share the same tunnel.
    """

    def __init__(
        self,
        resolver: CredentialResolver,
        *,
        connect_timeout: float = 15.0,
    ) -> None:
        self._resolver = resolver
        self._connect_timeout = connect_timeout
        self._tunnels: dict[_TunnelKey, asyncssh.SSHClientConnection] = {}
        self._locks: dict[_TunnelKey, asyncio.Lock] = {}

    async def get_tunnel(self, jump: JumpHost) -> asyncssh.SSHClientConnection:
        """Return a cached or newly opened bastion connection."""
        key = self._shared_key(jump)
        return await self._get_tunnel(jump, key, device_name=None)

    async def get_tunnel_for_device(
        self,
        jump: JumpHost,
        device: Device,
    ) -> asyncssh.SSHClientConnection:
        """Return a vManage tunnel scoped to one target device."""
        key = self._device_key(jump, device)
        return await self._get_tunnel(jump, key, device_name=device.name)

    async def _get_tunnel(
        self,
        jump: JumpHost,
        key: _TunnelKey,
        *,
        device_name: str | None,
    ) -> asyncssh.SSHClientConnection:
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            existing = self._tunnels.get(key)
            if existing is not None and not _connection_is_closing(existing):
                return existing

            credential = self._resolve_jump_credential(jump)
            kwargs = _credential_to_kwargs(credential)
            log = _log.bind(
                jump=f"{jump.username}@{jump.host}:{jump.port}",
                jump_mode=jump.mode,
                target_device=device_name,
            )
            log.info("jumphost_connect_attempt")
            try:
                async with asyncio.timeout(self._connect_timeout):
                    conn = await asyncssh.connect(
                        host=jump.host,
                        port=jump.port,
                        known_hosts=None,  # operators usually provision known_hosts separately
                        **kwargs,
                    )
            except asyncssh.PermissionDenied as exc:
                raise AuthenticationError(
                    f"jump host authentication denied: {jump.username}@{jump.host}"
                ) from exc
            except (OSError, asyncssh.Error) as exc:
                raise TerminalhackConnectionError(
                    f"jump host connection to {jump.host}:{jump.port} failed: {exc}"
                ) from exc
            except TimeoutError as exc:
                raise TerminalhackConnectionError(
                    f"jump host connect timed out after {self._connect_timeout:.1f}s"
                ) from exc

            self._tunnels[key] = conn
            log.info("jumphost_connected")
            return conn

    async def close_all(self) -> None:
        for key, conn in list(self._tunnels.items()):
            try:
                conn.close()
                await conn.wait_closed()
            except Exception:
                pass
            self._tunnels.pop(key, None)

    def _resolve_jump_credential(self, jump: JumpHost) -> ResolvedCredential:
        """Resolve credentials for a jump host using the same precedence as devices."""
        # Build a synthetic Device just to reuse CredentialResolver's logic.
        from terminalhack.inventory.models import DeviceAuth

        synthetic = Device(
            name=f"_jumphost_{jump.host}",
            host=jump.host,
            port=jump.port,
            username=jump.username,
            device_type="generic",
            auth=DeviceAuth(
                key_path=jump.key_path,
                password_var=jump.password_var,
                password=jump.password,
                use_agent=True,
            ),
        )
        return self._resolver.resolve(synthetic)

    def resolve_jump_credential(self, jump: JumpHost) -> ResolvedCredential:
        """Resolve credentials for a jump host without opening a tunnel."""
        return self._resolve_jump_credential(jump)

    @staticmethod
    def _shared_key(jump: JumpHost) -> _TunnelKey:
        return ("ssh", jump.host, jump.port, jump.username, "shared")

    @staticmethod
    def _device_key(jump: JumpHost, device: Device) -> _TunnelKey:
        return ("vmanage", jump.host, jump.port, jump.username, device.name)


def _credential_to_kwargs(c: ResolvedCredential) -> dict[str, Any]:
    """Translate a :class:`ResolvedCredential` into AsyncSSH connect kwargs."""
    kwargs: dict[str, Any] = {
        "username": c.username,
        "agent_forwarding": False,
        "x11_forwarding": False,
        "agent_path": None,
    }
    if c.use_agent:
        kwargs["agent_path"] = ()
    if c.private_key_path is not None:
        kwargs["client_keys"] = [str(c.private_key_path)]
        if c.private_key_passphrase is not None:
            kwargs["passphrase"] = c.private_key_passphrase.reveal_str()
    if c.password is not None:
        kwargs["password"] = c.password.reveal_str()
    return kwargs


def _connection_is_closing(conn: asyncssh.SSHClientConnection) -> bool:
    """Best-effort closing check for AsyncSSH connection objects."""
    is_closing = getattr(conn, "is_closing", None)
    return bool(is_closing()) if callable(is_closing) else False
