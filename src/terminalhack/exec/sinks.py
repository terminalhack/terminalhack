"""Pluggable consumers (sinks) of :mod:`exec.events`.

A *sink* receives :class:`ExecutionEvent` instances asynchronously. Multiple
sinks subscribe to the same event stream, enabling true fan-out: the same
event can land in the TUI pane, the on-disk log, and the SQLite index
simultaneously without the engine knowing about any of them.

A sink MUST tolerate slow downstream consumers without blocking the engine
forever: the broker uses bounded per-sink queues and drops the slowest
(or applies backpressure, depending on policy).
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from typing import Final

from terminalhack.exec.events import ExecutionEvent
from terminalhack.utils.logging import get_logger

_log = get_logger(__name__)

# Per-sink event queue size. Large enough to absorb bursts (a 'show tech-support'
# can produce thousands of chunks) without blocking the producer for slow sinks.
DEFAULT_SINK_QUEUE_SIZE: Final[int] = 1024

# Event kinds that may be silently dropped if a sink can't keep up.
#
# Inverted from the obvious "list lifecycle events" approach so that any
# *new* event kind defaults to lifecycle (blocking put) — losing an audit
# record like guardrail_evaluated or device_failed because someone forgot
# to update a list is much worse than briefly stalling the producer. The
# only event we actively classify as droppable is ``output_chunk``: a
# single ``show tech-support`` can emit thousands of chunks per second,
# and dropping a few rather than deadlocking the engine is the right
# tradeoff. Lossy chunk delivery is signaled to operators via
# ``sink_overflow_dropping_chunk`` warnings in the structured log.
BEST_EFFORT_EVENT_KINDS: Final[frozenset[str]] = frozenset({"output_chunk"})


class EventSink(ABC):
    """Abstract base for an event consumer."""

    @abstractmethod
    async def handle(self, event: ExecutionEvent) -> None:
        """Process a single event. MUST not raise (log or swallow internally)."""

    async def aclose(self) -> None:
        """Optional hook for sinks that need to flush/close resources."""
        return None


class CallbackSink(EventSink):
    """Adapter that wraps a plain async callable as an :class:`EventSink`."""

    def __init__(self, fn: Callable[[ExecutionEvent], Awaitable[None]]) -> None:
        self._fn = fn

    async def handle(self, event: ExecutionEvent) -> None:
        try:
            await self._fn(event)
        except Exception as exc:
            _log.warning("sink_callback_error", error=str(exc))


class EventBroker:
    """Fan-out broker that delivers each event to every registered sink.

    Each sink runs in its own task with a bounded queue. The broker exposes
    :meth:`publish` (used by the engine) and :meth:`run_until_done` (used by
    the engine driver) to ensure all queued events are drained before the
    pipeline exits.
    """

    def __init__(self, *, queue_size: int = DEFAULT_SINK_QUEUE_SIZE) -> None:
        self._sinks: list[tuple[EventSink, asyncio.Queue[ExecutionEvent | None]]] = []
        self._tasks: list[asyncio.Task[None]] = []
        self._queue_size = queue_size
        self._started = False
        self._closed = False

    def add_sink(self, sink: EventSink) -> None:
        if self._started:
            raise RuntimeError("cannot add sinks after broker has started")
        q: asyncio.Queue[ExecutionEvent | None] = asyncio.Queue(maxsize=self._queue_size)
        self._sinks.append((sink, q))

    async def start(self) -> None:
        if self._started:
            return
        self._started = True
        for sink, queue in self._sinks:
            self._tasks.append(asyncio.create_task(self._drain(sink, queue)))

    async def publish(self, event: ExecutionEvent) -> None:
        if not self._started:
            raise RuntimeError("EventBroker.publish called before start()")
        if self._closed:
            return
        # Lifecycle is the safe default — see BEST_EFFORT_EVENT_KINDS for why
        # we list droppable events instead of lifecycle ones. Lifecycle events
        # use blocking put because losing one would silently corrupt the audit
        # trail (a missing ``device_failed``, ``guardrail_evaluated``, or
        # ``command_end`` would leave consumers in an inconsistent state with
        # no way to detect the loss).
        is_best_effort = event.kind in BEST_EFFORT_EVENT_KINDS
        for sink, queue in self._sinks:
            if is_best_effort:
                try:
                    queue.put_nowait(event)
                except asyncio.QueueFull:
                    _log.warning(
                        "sink_overflow_dropping_chunk",
                        sink=type(sink).__name__,
                    )
            else:
                await queue.put(event)

    async def aclose(self) -> None:
        """Drain all sink queues and stop the worker tasks."""
        if self._closed:
            return
        self._closed = True
        for _sink, queue in self._sinks:
            await queue.put(None)  # sentinel
        await asyncio.gather(*self._tasks, return_exceptions=True)
        for sink, _ in self._sinks:
            try:
                await sink.aclose()
            except Exception as exc:
                _log.warning("sink_close_error", sink=type(sink).__name__, error=str(exc))

    @staticmethod
    async def _drain(
        sink: EventSink, queue: asyncio.Queue[ExecutionEvent | None]
    ) -> None:
        while True:
            event = await queue.get()
            if event is None:
                return
            try:
                await sink.handle(event)
            except Exception as exc:
                _log.warning("sink_handle_error", sink=type(sink).__name__, error=str(exc))
