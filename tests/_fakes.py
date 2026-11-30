"""Test doubles for the playbook end-to-end tests.

These fakes replace the real :class:`~terminalhack.ssh.pool.ConnectionPool`
and :class:`~terminalhack.ssh.client.SSHClient` with deterministic,
scriptable stand-ins that expose only the surface the engine actually
relies on:

* ``pool.acquire(device)`` - an async context manager yielding a client
* ``client.stream(command)`` - an async generator yielding ``OutputChunk``

The engine touches nothing else on the SSH layer (no ``run``, no
``connect``, no policy fields), so a hand-written duck-typed pair gives
us full control over per-command behaviour without dragging
``asyncssh`` into the test path.

Hand-written fakes are preferred over ``unittest.mock`` here because
``SSHClient.stream`` is an async generator. Mocks struggle to model that
correctly (you end up with three layers of ``AsyncMock`` to make
``async for`` work), and ``client.calls`` / ``pool.acquires`` are far
more readable than ``mock.call_args_list``.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

from terminalhack.exec.events import ExecutionEvent
from terminalhack.exec.sinks import EventSink
from terminalhack.inventory.models import Device
from terminalhack.ssh.client import OutputChunk

__all__ = [
    "FakePool",
    "FakeSSHClient",
    "RecordingSink",
    "StreamScript",
    "stderr_chunk",
    "stdout_chunk",
]


# ---------------------------------------------------------------------------
# Scripted stream
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class StreamScript:
    """How a single command should behave on a single device.

    Attributes
    ----------
    chunks
        :class:`OutputChunk` objects yielded in order. Both stdout and
        stderr can be mixed; the consumer sees them exactly as supplied.
    delay_before_first
        Awaitable sleep injected before the first chunk. Used to drive
        per-step timeout tests deterministically.
    raise_on_call
        Exception raised instead of yielding anything. Lets a test
        simulate a transport-level failure mid-stream (the engine treats
        it as a step failure).
    """

    chunks: tuple[OutputChunk, ...] = ()
    delay_before_first: float = 0.0
    raise_on_call: BaseException | None = None


def stdout_chunk(text: str) -> OutputChunk:
    """Build a stdout :class:`OutputChunk` with a fresh monotonic stamp."""
    return OutputChunk(stream="stdout", text=text, monotonic_ts=time.monotonic())


def stderr_chunk(text: str) -> OutputChunk:
    """Build a stderr :class:`OutputChunk` with a fresh monotonic stamp."""
    return OutputChunk(stream="stderr", text=text, monotonic_ts=time.monotonic())


# ---------------------------------------------------------------------------
# Fake SSH client
# ---------------------------------------------------------------------------


class FakeSSHClient:
    """Records every command issued and yields scripted output.

    The class mimics the public surface of
    :class:`terminalhack.ssh.client.SSHClient` that the engine consumes,
    namely the async-iterator ``stream(command)`` method. No ``connect``,
    no ``run``, no ``close`` - the fake is leak-free by construction.
    """

    def __init__(
        self,
        device_name: str,
        scripts: dict[str, StreamScript] | None = None,
        *,
        default_script: StreamScript | None = None,
    ) -> None:
        """Build a fake client.

        Parameters
        ----------
        device_name
            Logical name; preserved purely for assertion ergonomics.
        scripts
            Mapping of *rendered* command string to its :class:`StreamScript`.
            Lookup is by exact match, so tests must script the command
            after Jinja rendering (which is usually identical to the
            literal in the playbook).
        default_script
            Returned when an unscripted command arrives. Defaults to
            ``None``, which is interpreted as "succeed silently with no
            output" - a realistic stand-in for ``terminal length 0`` or
            ``configure terminal``.
        """
        self.device_name = device_name
        self._scripts = dict(scripts or {})
        self._default = default_script
        # Public so tests can assert on the exact sequence of commands
        # actually sent. The engine guarantees per-device serial calls,
        # so this list is meaningful without locking.
        self.calls: list[str] = []

    async def stream(self, command: str) -> AsyncIterator[OutputChunk]:
        """Stream chunks for ``command``.

        Always returns an async generator (the presence of ``yield`` in
        the body makes it one regardless of whether any yield path is
        actually exercised), so the engine's ``async for chunk in
        client.stream(...)`` always works.
        """
        # Record before any awaits so a cancelled stream still appears
        # in `calls`. This mirrors the real client, where the SSH
        # process is started before the first chunk arrives.
        self.calls.append(command)

        script = self._scripts.get(command, self._default)
        if script is None:
            # No script means "succeed with empty output". Equivalent
            # to a successful CLI command that produced no stdout (e.g.
            # ``terminal length 0`` on Cisco IOS).
            return

        if script.raise_on_call is not None:
            # Transport failure simulation. The engine catches this in
            # ``_run_step``'s except block and marks the step failed.
            raise script.raise_on_call

        if script.delay_before_first > 0:
            # Real wall-clock sleep so ``asyncio.timeout(...)`` in the
            # engine fires naturally.
            await asyncio.sleep(script.delay_before_first)

        for chunk in script.chunks:
            yield chunk


# ---------------------------------------------------------------------------
# Fake connection pool
# ---------------------------------------------------------------------------


class FakePool:
    """Stand-in for :class:`~terminalhack.ssh.pool.ConnectionPool`.

    The engine only uses ``async with pool.acquire(device) as client:``
    so this duck-typed implementation suffices. ``self.acquires``
    captures the sequence of device names the engine actually attempted
    to contact, which lets tests assert on cancellation and dry-run
    behaviour without any introspection of internal state.
    """

    def __init__(self, clients: dict[str, FakeSSHClient]) -> None:
        self._clients = dict(clients)
        # Public so tests can assert ``pool.acquires == ["r1", "r2"]``
        # or ``"r2" not in pool.acquires`` directly.
        self.acquires: list[str] = []

    @asynccontextmanager
    async def acquire(self, device: Device) -> AsyncIterator[FakeSSHClient]:
        """Yield the fake client registered for ``device.name``.

        Raises ``RuntimeError`` if no client is registered, which catches
        test-setup mistakes loudly instead of producing a confusing
        AttributeError later.
        """
        self.acquires.append(device.name)
        client = self._clients.get(device.name)
        if client is None:
            raise RuntimeError(
                f"FakePool has no client registered for device {device.name!r}"
            )
        try:
            yield client
        finally:
            # Nothing to release; declared explicitly so the contract is
            # obvious to anyone reading the test.
            pass


# ---------------------------------------------------------------------------
# Recording sink
# ---------------------------------------------------------------------------


class RecordingSink(EventSink):
    """Sink that appends every event to ``self.events``.

    Tests use it to assert on the exact event stream the engine emits
    (order, content, presence/absence of ``StepSkipped`` etc.). Combined
    with the real :class:`~terminalhack.exec.sinks.EventBroker`, this
    exercises the full fan-out path without any custom plumbing.
    """

    def __init__(self) -> None:
        self.events: list[ExecutionEvent] = []

    async def handle(self, event: ExecutionEvent) -> None:
        self.events.append(event)
