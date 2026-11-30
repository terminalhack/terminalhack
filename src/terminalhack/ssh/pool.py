"""Connection pool that produces ready-to-use :class:`SSHClient` instances.

The pool is **per-execution-session**, not a long-lived global. A run/exec
invocation builds one pool, hands out clients keyed by device name, and
closes everything at the end. This keeps lifetimes obvious and avoids
"who owns this socket?" bugs.

Concurrency is bounded by an :class:`asyncio.Semaphore` so we never blow
through the host's socket limits when running against thousands of devices.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import TYPE_CHECKING

from terminalhack.auth.credentials import CredentialResolver, ResolvedCredential
from terminalhack.errors import TerminalhackError
from terminalhack.inventory.models import Device, Inventory
from terminalhack.ssh.client import ConnectOptions, SSHClient
from terminalhack.ssh.jumphost import JumpHostManager
from terminalhack.utils.logging import get_logger

if TYPE_CHECKING:
    from collections.abc import Iterable

_log = get_logger(__name__)


class ConnectionPool:
    """Async connection pool with per-device caching and bounded concurrency.

    The pool is intended to live for a single batch operation. Use it as an
    async context manager so every connection is closed deterministically::

        async with ConnectionPool(inventory, resolver, max_concurrency=20) as pool:
            async with pool.acquire(device) as client:
                async for chunk in client.stream("show version"):
                    ...
    """

    def __init__(
        self,
        inventory: Inventory,
        resolver: CredentialResolver,
        *,
        options: ConnectOptions | None = None,
        max_concurrency: int = 16,
    ) -> None:
        if max_concurrency <= 0:
            raise TerminalhackError("max_concurrency must be > 0")
        self._inventory = inventory
        self._resolver = resolver
        self._options = options or ConnectOptions()
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._jumphosts = JumpHostManager(
            resolver, connect_timeout=self._options.connect_timeout
        )
        self._clients: dict[str, SSHClient] = {}
        self._client_locks: dict[str, asyncio.Lock] = {}
        self._closed = False

    @property
    def max_concurrency(self) -> int:
        return self._semaphore._value if not self._semaphore.locked() else 0

    # Lifecycle ----------------------------------------------------------------

    async def __aenter__(self) -> ConnectionPool:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close()

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        # Close per-device clients first, then jump-host tunnels they used.
        await asyncio.gather(
            *(self._safe_close(c) for c in self._clients.values()),
            return_exceptions=True,
        )
        self._clients.clear()
        await self._jumphosts.close_all()

    @staticmethod
    async def _safe_close(client: SSHClient) -> None:
        with suppress(Exception):
            await client.close()

    # Public API ---------------------------------------------------------------

    @asynccontextmanager
    async def acquire(self, device: Device) -> AsyncIterator[SSHClient]:
        """Borrow a connected :class:`SSHClient` for ``device``.

        The client is reused on subsequent calls within the same pool. The
        semaphore wraps acquisition (not the entire usage) so concurrent
        consumers of the *same* device share one connection without
        deadlocking the global concurrency budget.
        """
        if self._closed:
            raise TerminalhackError("connection pool is closed")
        client = await self._get_or_create(device)
        # We bound concurrency on connection establishment, not on each
        # command issued, because the SSH connection is the expensive thing.
        try:
            yield client
        finally:
            # No release semantics yet (we keep clients open for reuse).
            pass

    async def warmup(self, devices: Iterable[Device]) -> dict[str, BaseException | None]:
        """Pre-establish connections to a set of devices in parallel.

        Returns a map of device name -> exception (or ``None`` for success).
        Useful before issuing a batch of commands so the user sees connection
        problems up front instead of intermixed with command output.
        """
        results: dict[str, BaseException | None] = {}

        async def one(d: Device) -> None:
            try:
                await self._get_or_create(d)
                results[d.name] = None
            except BaseException as exc:
                results[d.name] = exc

        await asyncio.gather(*(one(d) for d in devices))
        return results

    # Internal -----------------------------------------------------------------

    async def _get_or_create(self, device: Device) -> SSHClient:
        existing = self._clients.get(device.name)
        if existing is not None and existing.is_connected:
            return existing

        lock = self._client_locks.setdefault(device.name, asyncio.Lock())
        async with lock:
            existing = self._clients.get(device.name)
            if existing is not None and existing.is_connected:
                return existing

            async with self._semaphore:
                credential = self._resolver.resolve(
                    device, default_username=self._inventory.defaults.username
                )
                tunnel = None
                vmanage_credential: ResolvedCredential | None = None
                if device.jump_host is not None:
                    if device.jump_host.mode == "vmanage":
                        vmanage_credential = self._jumphosts.resolve_jump_credential(
                            device.jump_host
                        )
                    else:
                        tunnel = await self._jumphosts.get_tunnel(device.jump_host)
                client = SSHClient(
                    device,
                    credential,
                    options=self._options,
                    tunnel=tunnel,
                    vmanage_credential=vmanage_credential,
                )
                try:
                    await client.connect()
                except BaseException:
                    # On failure, scrub the credential we just resolved.
                    credential.zeroize()
                    if vmanage_credential is not None:
                        vmanage_credential.zeroize()
                    raise
                self._clients[device.name] = client
                return client
