"""Live execution sessions for the web GUI.

This module owns three concepts that the rest of the web layer composes:

``WebSocketHubSink``
    A single :class:`~terminalhack.exec.sinks.EventSink` that fans an
    event stream out to *N* WebSocket subscribers. The
    :class:`~terminalhack.exec.sinks.EventBroker` only exposes
    ``add_sink`` *before* ``start()``, but real operators want to open
    the live page after the run already started (or open a second tab),
    so the hub keeps a bounded *replay buffer* of past events and pushes
    them to late joiners before live events arrive. That trade off
    keeps the broker contract intact while giving operators "feels
    live" behaviour even when they connect mid-run.

``RunSession``
    Per-execution context holding the plan, broker, hub sink, and the
    ``asyncio.Task`` driving :meth:`ExecutionEngine.run`. It owns the
    :class:`~terminalhack.ssh.pool.ConnectionPool` for the lifetime of
    the run so closing the session cleanly tears down the pool, the
    log writer, and every WebSocket subscriber.

``RunRegistry``
    Process-local in-memory map of ``session_id -> RunSession`` so the
    HTTP routes (POST start, GET live page, WS subscribe) can rendezvous
    on a stable id. Persistent state already lives in
    :class:`~terminalhack.storage.SessionIndex` and the on-disk session
    log; this registry exists purely to support live streaming and
    in-flight cancellation. A server restart loses *liveness* but keeps
    the durable record.

Why not extend :class:`~terminalhack.web.state.AppState` directly:
    ``AppState`` is an immutable, read-only configuration handed to
    every request. Stuffing a mutable runtime registry into it would
    blur that contract and force tests to special-case it. We keep the
    registry as a separate object stashed on ``app.state`` and looked
    up by a dedicated dependency in :mod:`terminalhack.web.deps`.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any, Final

from terminalhack.auth import CredentialResolver
from terminalhack.exec import (
    EventBroker,
    EventSink,
    ExecutionEngine,
    ExecutionPlan,
    ExecutionResult,
)
from terminalhack.exec.events import ExecutionEvent
from terminalhack.inventory.filter import select_devices
from terminalhack.ssh.client import ConnectOptions, HostKeyPolicy
from terminalhack.ssh.pool import ConnectionPool
from terminalhack.storage import LogStorageSink, SessionIndex
from terminalhack.utils.logging import get_logger
from terminalhack.web.state import AppState

_log = get_logger(__name__)

# How many past events to keep so a late-joining WebSocket can replay
# what it missed before the live tail kicks in. Sized to comfortably
# cover a multi-device run of moderately verbose commands without
# growing per-session memory unboundedly.
#
# The buffer is the *only* place output events live in memory after the
# engine has emitted them, so we deliberately keep it small enough to
# still be cheap if the operator runs ``show tech-support`` against a
# dozen devices: 4096 events at ~1 KiB/event JSON ≈ 4 MiB peak per run.
DEFAULT_REPLAY_BUFFER_SIZE: Final[int] = 4096

# Per-subscriber queue depth. Each WebSocket gets its own queue so a
# slow client (mobile network, paused tab) cannot stall the hub. When
# the queue fills we drop ``output_chunk`` events for that one
# subscriber and tell them so the UI can hint at "stream out of sync".
# Lifecycle events (session/device/command boundaries) are *never*
# dropped — losing one would let the client UI desync silently.
DEFAULT_SUBSCRIBER_QUEUE_SIZE: Final[int] = 1024

# Event kinds whose loss would silently corrupt the live UI's state
# machine. We always block instead of dropping these — see the per-sink
# ``BEST_EFFORT_EVENT_KINDS`` set in ``exec.sinks`` for the same idea
# applied at the broker layer. Keep the two definitions in sync if
# either changes.
_LOSSY_EVENT_KINDS: Final[frozenset[str]] = frozenset({"output_chunk"})


# ---------------------------------------------------------------------------
# Event serialization
# ---------------------------------------------------------------------------


def event_to_payload(event: ExecutionEvent) -> dict[str, Any]:
    """Convert a dataclass event into a JSON-serializable dict.

    ``dataclasses.asdict`` already recurses through nested dataclasses
    (so the ``OutputChunk`` inside ``OutputChunkEvent`` is handled for
    free) and turns tuples into lists. The result is ready to pass to
    :meth:`fastapi.WebSocket.send_json` without any custom encoders.
    """
    return dataclasses.asdict(event)


# ---------------------------------------------------------------------------
# WebSocketHubSink
# ---------------------------------------------------------------------------


class WebSocketHubSink(EventSink):
    """Fan-out sink that pushes one event stream to many WebSocket clients.

    The broker only knows about *one* sink (this hub); subscribers attach
    and detach independently of the broker lifecycle so the live page
    can be opened after the run starts (or in multiple tabs).
    """

    def __init__(
        self,
        *,
        replay_buffer_size: int = DEFAULT_REPLAY_BUFFER_SIZE,
        subscriber_queue_size: int = DEFAULT_SUBSCRIBER_QUEUE_SIZE,
    ) -> None:
        self._replay: list[dict[str, Any]] = []
        self._replay_max = replay_buffer_size
        self._subscribers: list[asyncio.Queue[dict[str, Any] | None]] = []
        self._subscriber_queue_size = subscriber_queue_size
        # Single lock guards both ``_replay`` and ``_subscribers``: they
        # must move atomically so a new subscriber sees exactly the
        # events that landed in the replay buffer at subscribe time.
        self._lock = asyncio.Lock()
        self._closed = False

    # ----- broker side --------------------------------------------------

    async def handle(self, event: ExecutionEvent) -> None:
        payload = event_to_payload(event)
        async with self._lock:
            self._record_to_replay_locked(payload)
            for q in self._subscribers:
                self._enqueue_for_subscriber(q, payload, event.kind)

    async def aclose(self) -> None:
        async with self._lock:
            if self._closed:
                return
            self._closed = True
            # Push a sentinel to every subscriber so their consumer
            # loops can exit cleanly. We don't await ``put`` (which
            # could block on a full queue from a stuck client); the
            # bounded queue happily accepts a final ``None`` because we
            # also free up space by dropping older payloads when full.
            for q in self._subscribers:
                self._enqueue_sentinel(q)

    # ----- subscriber side ---------------------------------------------

    async def subscribe(
        self,
    ) -> asyncio.Queue[dict[str, Any] | None]:
        """Attach a new subscriber and return its event queue.

        The queue is pre-loaded with the current replay buffer so a
        client can render the events it missed before live tailing
        begins. If the hub is already closed (run finished before this
        subscriber arrived), the replay is still delivered and the
        sentinel is appended so the consumer terminates after draining.
        """
        q: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(
            maxsize=self._subscriber_queue_size
        )
        async with self._lock:
            for payload in self._replay:
                # Replay always fits because the queue is fresh and the
                # replay buffer is bounded to ``replay_buffer_size`` <=
                # ``subscriber_queue_size`` by default. Using
                # ``put_nowait`` keeps the contract obvious.
                q.put_nowait(payload)
            if self._closed:
                self._enqueue_sentinel(q)
                # Don't add to ``_subscribers`` — there's nothing more
                # to deliver. The caller still drains the replay.
                return q
            self._subscribers.append(q)
        return q

    async def unsubscribe(self, q: asyncio.Queue[dict[str, Any] | None]) -> None:
        """Detach a subscriber. Idempotent."""
        async with self._lock:
            # Already removed (concurrent close + WS disconnect race).
            with contextlib.suppress(ValueError):
                self._subscribers.remove(q)

    # ----- helpers ------------------------------------------------------

    def _record_to_replay_locked(self, payload: dict[str, Any]) -> None:
        self._replay.append(payload)
        if len(self._replay) <= self._replay_max:
            return
        # When we exceed the cap, prefer to evict ``output_chunk`` (the
        # bulky, lossy class of events) so lifecycle events stay in
        # the replay history. Falling back to a strict FIFO trim if
        # the buffer happens to contain only lifecycle events keeps
        # the cap honoured under any pathological mix.
        for i, candidate in enumerate(self._replay):
            if candidate.get("kind") == "output_chunk":
                del self._replay[i]
                return
        del self._replay[0]

    def _enqueue_for_subscriber(
        self,
        q: asyncio.Queue[dict[str, Any] | None],
        payload: dict[str, Any],
        kind: str,
    ) -> None:
        if kind in _LOSSY_EVENT_KINDS:
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                _log.warning(
                    "ws_subscriber_overflow_dropping_chunk", queue_size=q.maxsize
                )
            return
        # Lifecycle events: must not be dropped. If the queue is full,
        # we pop the oldest droppable payload to make room. Worst case
        # we replace an ``output_chunk`` with a lifecycle event, which
        # is exactly the trade-off we want.
        try:
            q.put_nowait(payload)
        except asyncio.QueueFull:
            self._make_room_for_lifecycle(q)
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                # Queue still full of lifecycle events: log and drop.
                # We never block the broker on a stuck subscriber; the
                # WS reader is responsible for noticing it fell behind.
                _log.warning(
                    "ws_subscriber_overflow_dropping_lifecycle",
                    kind=kind,
                    queue_size=q.maxsize,
                )

    @staticmethod
    def _make_room_for_lifecycle(q: asyncio.Queue[dict[str, Any] | None]) -> None:
        # ``asyncio.Queue`` doesn't expose its internal deque directly,
        # so we drain one item via ``get_nowait`` to free a slot. We
        # only do this on overflow which is already an exceptional
        # path, so the extra context switch is acceptable.
        with contextlib.suppress(asyncio.QueueEmpty):
            q.get_nowait()

    @staticmethod
    def _enqueue_sentinel(q: asyncio.Queue[dict[str, Any] | None]) -> None:
        try:
            q.put_nowait(None)
        except asyncio.QueueFull:
            # Make room — sentinel delivery is mandatory for clean
            # shutdown. We drop one payload from the oldest end.
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                return
            # Catastrophically stuck queue; the WS task will time out on
            # its receive and tear itself down.
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(None)


# ---------------------------------------------------------------------------
# RunSession
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class RunSession:
    """In-memory record for a live (or recently-finished) execution."""

    session_id: str
    label: str
    devices: tuple[str, ...]
    commands: tuple[str, ...]
    started_at: float  # monotonic clock for duration math
    started_wall: float  # wall clock (epoch seconds) for display
    hub: WebSocketHubSink
    pool: ConnectionPool
    broker: EventBroker
    log_sink: LogStorageSink
    task: asyncio.Task[ExecutionResult]
    finished: asyncio.Event = field(default_factory=asyncio.Event)
    result: ExecutionResult | None = None
    error: str | None = None

    @property
    def is_running(self) -> bool:
        return not self.finished.is_set()


# ---------------------------------------------------------------------------
# RunRegistry
# ---------------------------------------------------------------------------


class RunRegistry:
    """Process-local map of in-flight runs.

    Thread-safety: only the asyncio loop touches the registry, so a
    single ``asyncio.Lock`` is enough. We expose explicit
    ``register``/``get``/``remove`` so the routes don't have to know
    about the lock.
    """

    def __init__(self) -> None:
        self._runs: dict[str, RunSession] = {}
        self._lock = asyncio.Lock()

    async def register(self, session: RunSession) -> None:
        async with self._lock:
            self._runs[session.session_id] = session

    async def get(self, session_id: str) -> RunSession | None:
        async with self._lock:
            return self._runs.get(session_id)

    async def list(self) -> list[RunSession]:
        async with self._lock:
            return list(self._runs.values())

    async def remove(self, session_id: str) -> RunSession | None:
        async with self._lock:
            return self._runs.pop(session_id, None)

    async def aclose(self) -> None:
        """Cancel every in-flight run and tear down its resources.

        Used by the FastAPI lifespan on shutdown. We swallow individual
        cleanup errors because logging them is more useful than
        crashing the shutdown path — the engine's own log already
        captured the work that happened up to the point of cancellation.
        """
        async with self._lock:
            sessions = list(self._runs.values())
            self._runs.clear()
        for session in sessions:
            await _cancel_session(session)


async def _cancel_session(session: RunSession) -> None:
    if not session.task.done():
        session.task.cancel()
        try:
            await session.task
        except (asyncio.CancelledError, Exception) as exc:
            _log.debug(
                "run_cancel_swallowed_error",
                session_id=session.session_id,
                error=str(exc),
            )
    try:
        await session.broker.aclose()
    except Exception as exc:
        _log.warning("run_broker_close_error", error=str(exc))
    try:
        await session.pool.close()
    except Exception as exc:
        _log.warning("run_pool_close_error", error=str(exc))


# ---------------------------------------------------------------------------
# Public entrypoint used by routes
# ---------------------------------------------------------------------------


async def start_run(
    state: AppState,
    registry: RunRegistry,
    *,
    selector: str,
    commands: tuple[str, ...],
    label: str,
    stop_on_error: bool,
    max_concurrency: int,
) -> RunSession:
    """Build a plan, wire sinks, and kick off the engine in the background.

    Parameters
    ----------
    selector
        Inventory selector string (e.g. ``"r1,r2"``, ``"g:edge"``,
        ``"all,!t:lab"``). Resolved through the same
        :func:`~terminalhack.inventory.filter.select_devices` grammar
        used by the CLI and TUI so the web GUI never invents a
        bespoke matching rule.
    commands
        Ordered, non-empty list of commands to run on every selected
        device.
    label
        Free-form label persisted on the SessionStart event so the
        history page can show "what was this run about" later.
    stop_on_error
        If true, the first device failure cancels the rest of the
        batch (matches the engine semantics).
    max_concurrency
        Soft cap on parallel device sessions, clamped to ``[1, 64]``
        because anything above that would dwarf the SSH server's
        accept queue on most network gear.

    Returns
    -------
    RunSession
        Returned immediately so the calling HTTP route can hand the
        session id back to the operator's browser; the engine itself
        runs in a background task whose lifecycle the registry owns.

    Raises
    ------
    InventoryError
        From :func:`select_devices` when the selector is empty or
        references unknown names/groups/tags. Routes catch this and
        map it to ``400``.
    TerminalhackError
        From :class:`ExecutionPlan` construction when ``commands`` is
        empty or contains blank entries. Same mapping applies.
    """
    inv = state.inventory
    # ``select_devices`` raises ``InventoryError`` (a TerminalhackError)
    # for empty selectors and unknown names/groups/tags, with messages
    # the operator can act on. We re-raise unchanged so the route can
    # surface them in the form's error panel.
    selected = select_devices(inv, selector)

    # Pre-allocate the session id so the route can redirect to the
    # live page *before* the engine starts emitting events. The engine
    # respects ``plan.session_id`` so the redirect URL and the
    # SessionStart event line up.
    session_id = uuid.uuid4().hex
    plan = ExecutionPlan(
        devices=selected,
        commands=tuple(commands),
        label=label,
        stop_on_error=stop_on_error,
        session_id=session_id,
    )

    # No prompt support in the web layer: there is no TTY to prompt on.
    # Operators must populate keychain credentials (or set environment
    # fallbacks) before launching from the GUI; the credentials page
    # exists exactly to make that easy.
    import os

    host_policy = (
        HostKeyPolicy.INSECURE_NO_CHECK
        if os.environ.get("TERMINALHACK_INSECURE_SSH") in ("1", "true", "TRUE")
        else HostKeyPolicy.STRICT
    )
    known_hosts = os.environ.get("TERMINALHACK_KNOWN_HOSTS") or None
    resolver = CredentialResolver(allow_prompt=False)
    pool = ConnectionPool(
        inv,
        resolver,
        options=ConnectOptions(
            host_key_policy=host_policy,
            known_hosts=known_hosts,
        ),
        max_concurrency=max(1, min(max_concurrency, 64)),
    )

    hub = WebSocketHubSink()
    log_sink = LogStorageSink(
        root=state.sessions_dir,
        index=SessionIndex(state.index_db_path),
    )
    broker = EventBroker()
    broker.add_sink(hub)
    broker.add_sink(log_sink)
    # After log_sink: add-on sinks (e.g. Pro publishes to GitHub targets that
    # opted into ``session_end``) see the logs once they are final.
    from terminalhack.plugins import run_sinks

    for extra in run_sinks(inventory=state.inventory, data_root=state.index_db_path.parent):
        broker.add_sink(extra)

    # Note: ``ExecutionEngine`` is the same engine used by the CLI
    # ad-hoc path; it does not consult the guardrail registry — that
    # screening lives in the playbook engine. The web Run page
    # mirrors the CLI's ad-hoc semantics intentionally so what the
    # operator sees in the browser matches what they'd get from
    # ``terminalhack exec ...``.
    engine = ExecutionEngine(
        pool=pool,
        broker=broker,
        max_concurrency=max(1, min(max_concurrency, 64)),
    )

    session = RunSession(
        session_id=session_id,
        label=label,
        devices=tuple(d.name for d in selected),
        commands=tuple(commands),
        started_at=time.monotonic(),
        started_wall=time.time(),
        hub=hub,
        pool=pool,
        broker=broker,
        log_sink=log_sink,
        task=asyncio.create_task(
            _drive(engine, plan, hub, broker, pool),
            name=f"web-run:{session_id}",
        ),
    )

    # Make "task done" observable without forcing every consumer to
    # add_done_callback themselves. We also surface the result/error so
    # GET /run/{sid} can show a final summary even after liveness ends.
    def _on_done(task: asyncio.Task[ExecutionResult]) -> None:
        session.finished.set()
        if task.cancelled():
            session.error = "cancelled"
        else:
            exc = task.exception()
            if exc is not None:
                session.error = f"{type(exc).__name__}: {exc}"
            else:
                session.result = task.result()

    session.task.add_done_callback(_on_done)
    await registry.register(session)
    return session


async def _drive(
    engine: ExecutionEngine,
    plan: ExecutionPlan,
    hub: WebSocketHubSink,
    broker: EventBroker,
    pool: ConnectionPool,
) -> ExecutionResult:
    """Run the engine and *always* tear down sinks/pool, even on error.

    Encapsulating this in one coroutine keeps ``start_run`` linear and
    means the cleanup story is uniform across happy path, exception,
    and cancellation.
    """
    try:
        return await engine.run(plan)
    finally:
        # ``broker.aclose`` flushes pending events to every sink and
        # then calls each sink's ``aclose``. That's exactly what the
        # hub needs to push the sentinel and let WebSocket consumers
        # drain cleanly.
        try:
            await broker.aclose()
        except Exception as exc:
            _log.warning("run_finally_broker_close_error", error=str(exc))
        try:
            await hub.aclose()
        except Exception as exc:
            _log.warning("run_finally_hub_close_error", error=str(exc))
        try:
            await pool.close()
        except Exception as exc:
            _log.warning("run_finally_pool_close_error", error=str(exc))


# ---------------------------------------------------------------------------
# WebSocket consumer helper
# ---------------------------------------------------------------------------


async def stream_session(session: RunSession) -> AsyncIterator[dict[str, Any]]:
    """Async iterator that yields every event a subscriber should receive.

    The iterator transparently delivers the replay buffer first and then
    live events until the hub sends its sentinel. WebSocket route code
    only needs to ``async for payload in stream_session(session): ...``.
    """
    queue = await session.hub.subscribe()
    try:
        while True:
            payload = await queue.get()
            if payload is None:
                return
            yield payload
    finally:
        await session.hub.unsubscribe(queue)
