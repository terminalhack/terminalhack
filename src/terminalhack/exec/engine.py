"""Batch command execution engine.

Drives one or more devices through one or more commands, emitting
:mod:`exec.events` to a fan-out :class:`EventBroker`. The engine itself
does not write logs, render UI, or know about parsing - those are sinks.

Concurrency model
-----------------

* Each device runs its commands sequentially (Cisco devices in particular
  do not enjoy two parallel CLI sessions).
* Up to ``max_concurrency`` devices run in parallel; the underlying
  :class:`ConnectionPool` enforces the same limit on socket creation.
* If ``stop_on_error`` is set, the first device failure cancels the
  remainder of the batch via an ``asyncio.Event``.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from terminalhack.errors import TerminalhackError
from terminalhack.exec.events import (
    CommandEnd,
    CommandStart,
    DeviceConnected,
    DeviceEnd,
    DeviceFailed,
    DeviceStart,
    OutputChunkEvent,
    SessionEnd,
    SessionStart,
)
from terminalhack.exec.sinks import EventBroker, EventSink
from terminalhack.inventory.models import Device
from terminalhack.ssh.pool import ConnectionPool
from terminalhack.utils.logging import get_logger

if TYPE_CHECKING:
    from terminalhack.ssh.client import SSHClient

_log = get_logger(__name__)


@dataclass(slots=True)
class ExecutionPlan:
    """What to run, on which devices, with what parallelism."""

    devices: tuple[Device, ...]
    commands: tuple[str, ...]
    label: str = ""
    stop_on_error: bool = False
    per_device_command_delay: float = 0.0  # seconds between commands on a device
    # Optional caller-supplied session id. Set this when the *initiator*
    # needs to know the id before the engine actually starts (e.g. the
    # web Run page returns the id from POST /run/start so the operator's
    # browser can immediately open the live view; the engine then uses
    # that pre-allocated id when it emits SessionStart). Empty string
    # means "let the engine pick a UUID", preserving the historical
    # contract for every callsite that doesn't care.
    session_id: str = ""

    def __post_init__(self) -> None:
        if not self.devices:
            raise TerminalhackError("execution plan has no devices")
        if not self.commands:
            raise TerminalhackError("execution plan has no commands")
        # Reject empty / whitespace-only commands defensively.
        for c in self.commands:
            if not c or not c.strip():
                raise TerminalhackError("commands must be non-empty strings")


@dataclass(slots=True)
class ExecutionResult:
    """Aggregate outcome reported once the engine drains."""

    session_id: str
    success_devices: tuple[str, ...] = field(default_factory=tuple)
    failed_devices: tuple[str, ...] = field(default_factory=tuple)
    duration_seconds: float = 0.0

    @property
    def succeeded(self) -> bool:
        return not self.failed_devices


class ExecutionEngine:
    """Run a :class:`ExecutionPlan` against the cluster, emitting events live."""

    def __init__(
        self,
        pool: ConnectionPool,
        broker: EventBroker,
        *,
        max_concurrency: int = 16,
    ) -> None:
        if max_concurrency <= 0:
            raise TerminalhackError("max_concurrency must be > 0")
        self._pool = pool
        self._broker = broker
        self._device_semaphore = asyncio.Semaphore(max_concurrency)

    async def run(self, plan: ExecutionPlan) -> ExecutionResult:
        # Honour a caller-supplied session id when present so the web Run
        # page (which has to know the id *before* the engine starts in
        # order to redirect the operator's browser to the live view) can
        # reserve it ahead of time. Falls back to a fresh UUID for every
        # other callsite — preserving the historical contract.
        session_id = plan.session_id or uuid.uuid4().hex
        await self._broker.start()

        await self._broker.publish(
            SessionStart(
                session_id=session_id,
                label=plan.label,
                devices=tuple(d.name for d in plan.devices),
                commands=plan.commands,
            )
        )

        cancel_event = asyncio.Event()
        succeeded: list[str] = []
        failed: list[str] = []

        start = time.monotonic()
        try:
            tasks = [
                asyncio.create_task(
                    self._run_device(session_id, device, plan, cancel_event),
                    name=f"exec:{device.name}",
                )
                for device in plan.devices
            ]
            for coro in asyncio.as_completed(tasks):
                device_name, ok = await coro
                if ok:
                    succeeded.append(device_name)
                else:
                    failed.append(device_name)
                    if plan.stop_on_error:
                        cancel_event.set()
        finally:
            duration = time.monotonic() - start
            await self._broker.publish(
                SessionEnd(
                    session_id=session_id,
                    success_count=len(succeeded),
                    failed_count=len(failed),
                    duration_seconds=duration,
                )
            )
            await self._broker.aclose()

        return ExecutionResult(
            session_id=session_id,
            success_devices=tuple(succeeded),
            failed_devices=tuple(failed),
            duration_seconds=duration,
        )

    # Internal -----------------------------------------------------------------

    async def _run_device(
        self,
        session_id: str,
        device: Device,
        plan: ExecutionPlan,
        cancel_event: asyncio.Event,
    ) -> tuple[str, bool]:
        await self._broker.publish(DeviceStart(session_id=session_id, device=device.name))
        success = True
        try:
            async with self._device_semaphore:
                if cancel_event.is_set():
                    raise TerminalhackError("cancelled before connect")
                async with self._pool.acquire(device) as client:
                    await self._broker.publish(
                        DeviceConnected(session_id=session_id, device=device.name)
                    )
                    for index, command in enumerate(plan.commands):
                        if cancel_event.is_set():
                            break
                        await self._run_one_command(
                            session_id, device.name, command, index, client
                        )
                        if plan.per_device_command_delay > 0:
                            await asyncio.sleep(plan.per_device_command_delay)
        except asyncio.CancelledError:
            success = False
            await self._broker.publish(
                DeviceFailed(
                    session_id=session_id,
                    device=device.name,
                    error="cancelled",
                    error_type="CancelledError",
                )
            )
            raise
        except BaseException as exc:
            success = False
            await self._broker.publish(
                DeviceFailed(
                    session_id=session_id,
                    device=device.name,
                    error=str(exc),
                    error_type=type(exc).__name__,
                )
            )
            _log.warning(
                "device_run_failed",
                device=device.name,
                error=str(exc),
                error_type=type(exc).__name__,
            )
        finally:
            await self._broker.publish(
                DeviceEnd(session_id=session_id, device=device.name, success=success)
            )
        return device.name, success

    async def _run_one_command(
        self,
        session_id: str,
        device_name: str,
        command: str,
        index: int,
        client: SSHClient,
    ) -> None:
        await self._broker.publish(
            CommandStart(
                session_id=session_id,
                device=device_name,
                command=command,
                index=index,
            )
        )
        start = time.monotonic()
        truncated = False
        error: str | None = None
        try:
            async for chunk in client.stream(command):
                await self._broker.publish(
                    OutputChunkEvent(
                        session_id=session_id,
                        device=device_name,
                        command=command,
                        chunk=chunk,
                    )
                )
        except BaseException as exc:
            error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            await self._broker.publish(
                CommandEnd(
                    session_id=session_id,
                    device=device_name,
                    command=command,
                    duration_seconds=time.monotonic() - start,
                    truncated=truncated,
                    error=error,
                )
            )


# Convenience wiring helpers ---------------------------------------------------


async def run_plan(
    pool: ConnectionPool,
    plan: ExecutionPlan,
    sinks: Iterable[EventSink],
    *,
    max_concurrency: int = 16,
) -> ExecutionResult:
    """Run a plan with the given sinks and return the aggregate result.

    Wires up an :class:`EventBroker`, registers each sink, and ensures
    everything is closed on exit. Most callers should use this rather than
    instantiating the engine and broker themselves.
    """
    broker = EventBroker()
    for s in sinks:
        broker.add_sink(s)
    engine = ExecutionEngine(pool, broker, max_concurrency=max_concurrency)
    return await engine.run(plan)


def make_plan(
    devices: Sequence[Device], commands: Sequence[str], **kwargs: Any
) -> ExecutionPlan:
    """Construct an :class:`ExecutionPlan` from sequences."""
    return ExecutionPlan(devices=tuple(devices), commands=tuple(commands), **kwargs)
