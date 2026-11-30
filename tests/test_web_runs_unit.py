"""Focused unit tests for ``terminalhack.web.runs`` internals.

Why this file exists separately from :mod:`tests.test_web_run`:

* :mod:`tests.test_web_run` exercises the ``/run`` and ``/ws/run`` HTTP
  surface end-to-end through ``TestClient``. Those tests prove that the
  *user-visible contract* works (form submission, redirect, WebSocket
  fan-out, cancel button), but they cannot easily reach into the
  hub/registry to assert the *internal* invariants — replay-buffer
  eviction policy, lifecycle-event preservation under backpressure,
  sentinel delivery on close, registry shutdown semantics — that the
  code documents but the integration layer only triggers indirectly.

This module pokes those invariants directly with synthetic events and
stub broker/pool objects, so a regression in the hub's eviction policy
or the registry's shutdown ordering fails one tiny, fast test instead
of being inferred from a flaky end-to-end timing failure later.

Conventions used by these tests:

* Synthetic events are constructed by hand. We never instantiate the
  real :class:`ExecutionEngine` here — that's the job of
  :mod:`tests.test_exec_engine`. The hub only cares about ``event.kind``
  and that ``dataclasses.asdict`` succeeds, so the event values are
  whatever's most readable.
* All hub assertions go through the public ``handle`` /
  ``subscribe`` / ``aclose`` surface; we never reach into
  ``_replay`` / ``_subscribers`` from the test side. That keeps the
  tests honest about the contract instead of the implementation.
* ``RunRegistry`` tests use minimal duck-typed stubs for ``EventBroker``,
  ``ConnectionPool``, ``LogStorageSink``, and ``WebSocketHubSink``
  because dataclass slots constrain *attribute names*, not the type of
  values assigned to them. This keeps the tests free of fixture / disk
  setup and lets us explicitly trigger broker.aclose() / pool.close()
  failures to verify the cleanup path swallows them.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from terminalhack.exec.events import (
    DeviceFailed,
    ExecutionEvent,
    OutputChunkEvent,
    SessionEnd,
    SessionStart,
)
from terminalhack.ssh.client import OutputChunk
from terminalhack.web.runs import (
    RunRegistry,
    RunSession,
    WebSocketHubSink,
    event_to_payload,
    stream_session,
)

# ---------------------------------------------------------------------------
# Event helpers
# ---------------------------------------------------------------------------


def _output_event(text: str = "x", *, device: str = "r1") -> OutputChunkEvent:
    """Build a minimal lossy event (``kind == "output_chunk"``)."""
    return OutputChunkEvent(
        session_id="sid",
        device=device,
        command="show ver",
        chunk=OutputChunk(stream="stdout", text=text, monotonic_ts=0.0),
    )


def _session_start(label: str = "lbl") -> SessionStart:
    """Build a minimal lifecycle event (``kind == "session_start"``)."""
    return SessionStart(session_id="sid", label=label, devices=("r1",), commands=("c",))


def _session_end() -> SessionEnd:
    """Lifecycle event used to assert lifecycle-vs-lossy ordering."""
    return SessionEnd(
        session_id="sid", success_count=1, failed_count=0, duration_seconds=0.0
    )


def _device_failed() -> DeviceFailed:
    """Another lifecycle event for FIFO-fallback tests."""
    return DeviceFailed(
        session_id="sid", device="r1", error="boom", error_type="RuntimeError"
    )


def _drain(q: asyncio.Queue[dict[str, Any] | None]) -> list[dict[str, Any] | None]:
    """Synchronously drain a queue without blocking.

    Tests use ``put_nowait`` / ``get_nowait`` for everything, so the
    queue always has the items already enqueued by the time we drain.
    """
    out: list[dict[str, Any] | None] = []
    while True:
        try:
            out.append(q.get_nowait())
        except asyncio.QueueEmpty:
            return out


# ===========================================================================
# event_to_payload
# ===========================================================================


def test_event_to_payload_returns_jsonable_dict_with_kind() -> None:
    """SessionStart serializes to a plain dict with the discriminator preserved.

    The hub stores payloads (not events) in its replay buffer and
    eviction logic keys off ``payload["kind"]``. If the serialiser
    ever drops the ``kind`` field the eviction policy silently falls
    back to FIFO — which is exactly the regression these tests
    further down rely on detecting.
    """
    payload = event_to_payload(_session_start("hello"))
    assert isinstance(payload, dict)
    assert payload["kind"] == "session_start"
    assert payload["label"] == "hello"
    # ``dataclasses.asdict`` preserves tuples as tuples; the JSON
    # encoder downstream of ``WebSocket.send_json`` is what converts
    # them to lists on the wire. The sink therefore returns the
    # native shape; this test fixes the contract here so a future
    # refactor that swaps in a custom encoder doesn't silently
    # change the ordering / typing.
    assert payload["devices"] == ("r1",)
    assert payload["commands"] == ("c",)


# ===========================================================================
# WebSocketHubSink — replay buffer eviction
# ===========================================================================


@pytest.mark.asyncio
async def test_replay_evicts_output_chunks_first_when_at_cap() -> None:
    """Mixed buffer at cap: the *first* lossy event is evicted, not a lifecycle one.

    Setup: cap=4, push [lifecycle, lossy, lossy, lossy] (full), then
    push one more lifecycle event. Eviction must remove a lossy event
    so the lifecycle stays in replay history.
    """
    hub = WebSocketHubSink(replay_buffer_size=4, subscriber_queue_size=64)

    # Fill exactly to cap with mixed kinds.
    await hub.handle(_session_start("first"))
    await hub.handle(_output_event("a"))
    await hub.handle(_output_event("b"))
    await hub.handle(_output_event("c"))

    # One past cap: should evict an output_chunk, not the lifecycle.
    await hub.handle(_session_end())

    q = await hub.subscribe()
    payloads = _drain(q)

    kinds = [p["kind"] for p in payloads if p is not None]
    # The first event (session_start) and the last event (session_end)
    # must both be present; one output_chunk is gone.
    assert kinds.count("session_start") == 1
    assert kinds.count("session_end") == 1
    assert kinds.count("output_chunk") == 2  # one of the three was evicted
    assert len(kinds) == 4  # cap honored


@pytest.mark.asyncio
async def test_replay_falls_back_to_fifo_when_only_lifecycle_events() -> None:
    """All-lifecycle buffer at cap: oldest lifecycle is dropped (no lossy candidate).

    Setup: cap=2, push two lifecycle events to fill, then push a third
    lifecycle event. With nothing droppable preferred, we expect FIFO
    eviction: the first event is gone.
    """
    hub = WebSocketHubSink(replay_buffer_size=2, subscriber_queue_size=64)

    await hub.handle(_session_start("first"))
    await hub.handle(_device_failed())
    await hub.handle(_session_end())  # one over cap

    q = await hub.subscribe()
    payloads = _drain(q)
    kinds = [p["kind"] for p in payloads if p is not None]
    # Cap honored, oldest dropped.
    assert kinds == ["device_failed", "session_end"]


@pytest.mark.asyncio
async def test_replay_keeps_everything_when_under_cap() -> None:
    """Sanity: nothing is evicted while under the cap, regardless of kind mix."""
    hub = WebSocketHubSink(replay_buffer_size=8, subscriber_queue_size=64)

    # Annotate the list explicitly: the heterogeneous union of event
    # subclasses widens to ``object`` without it, which trips
    # ``WebSocketHubSink.handle``'s typed parameter.
    events: list[ExecutionEvent] = [
        _session_start("s"),
        _output_event("a"),
        _output_event("b"),
        _session_end(),
    ]
    for event in events:
        await hub.handle(event)

    q = await hub.subscribe()
    payloads = _drain(q)
    kinds = [p["kind"] for p in payloads if p is not None]
    assert kinds == ["session_start", "output_chunk", "output_chunk", "session_end"]


# ===========================================================================
# WebSocketHubSink — subscriber backpressure
# ===========================================================================


@pytest.mark.asyncio
async def test_full_subscriber_queue_drops_lossy_event_silently() -> None:
    """A slow subscriber loses ``output_chunk`` payloads but never blocks the hub.

    Setup: subscribe first so the queue receives every event. Push two
    output_chunks (queue full at cap=2), then push a third. The third
    must be dropped silently — no exception, no eviction of the prior
    chunks.
    """
    # Replay larger than queue so the subscriber sees all events that
    # *did* fit in the queue, in the order they were enqueued.
    hub = WebSocketHubSink(replay_buffer_size=64, subscriber_queue_size=2)

    q = await hub.subscribe()  # subscribe BEFORE producing
    await hub.handle(_output_event("a"))  # queue=[a]
    await hub.handle(_output_event("b"))  # queue=[a,b] (full)
    await hub.handle(_output_event("c"))  # dropped silently

    drained = [p for p in _drain(q) if p is not None]
    texts = [p["chunk"]["text"] for p in drained]
    assert texts == ["a", "b"]  # third lossy event evicted


@pytest.mark.asyncio
async def test_full_subscriber_queue_makes_room_for_lifecycle_event() -> None:
    """A lifecycle event evicts the oldest item to fit, even when the queue is full.

    This is the headline trade-off documented in ``runs.py``: rather
    than block the broker on a stuck consumer, the hub sacrifices one
    historical payload so the next lifecycle frame still reaches the UI
    and the client state machine doesn't desync.
    """
    hub = WebSocketHubSink(replay_buffer_size=64, subscriber_queue_size=2)

    q = await hub.subscribe()
    await hub.handle(_output_event("a"))  # queue=[a]
    await hub.handle(_output_event("b"))  # queue=[a,b] (full)
    await hub.handle(_session_end())  # evicts oldest, lifecycle takes its slot

    drained = [p for p in _drain(q) if p is not None]
    kinds = [p["kind"] for p in drained]
    # The lifecycle event must have arrived. Exactly one lossy chunk
    # got evicted to make room (the eviction policy doesn't promise
    # *which* one, only that one slot was freed).
    assert "session_end" in kinds
    assert len(drained) == 2
    assert kinds.count("output_chunk") == 1


# ===========================================================================
# WebSocketHubSink — lifecycle and idempotency
# ===========================================================================


@pytest.mark.asyncio
async def test_aclose_pushes_sentinel_to_active_subscribers() -> None:
    """``aclose`` enqueues ``None`` to every live queue so consumers exit cleanly.

    Without this, a WebSocket consumer doing ``while payload := await
    queue.get()`` would block forever after the run finishes.
    """
    hub = WebSocketHubSink(replay_buffer_size=4, subscriber_queue_size=4)
    q1 = await hub.subscribe()
    q2 = await hub.subscribe()

    await hub.handle(_session_start("s"))
    await hub.aclose()

    # Sentinel is the last item on every subscribed queue.
    items_q1 = _drain(q1)
    items_q2 = _drain(q2)
    assert items_q1[-1] is None
    assert items_q2[-1] is None
    # And the lifecycle event arrived first on each.
    assert items_q1[0] is not None and items_q1[0]["kind"] == "session_start"
    assert items_q2[0] is not None and items_q2[0]["kind"] == "session_start"


@pytest.mark.asyncio
async def test_aclose_is_idempotent() -> None:
    """Calling ``aclose`` twice must not raise or push a second sentinel.

    The lifespan teardown can race with the engine's own ``finally``
    block — both routes call ``hub.aclose``. The second call has to
    be a no-op so neither path wraps it in defensive try/except just
    to dodge double-close noise.
    """
    hub = WebSocketHubSink(replay_buffer_size=4, subscriber_queue_size=4)
    q = await hub.subscribe()

    await hub.aclose()
    await hub.aclose()  # must not raise

    # Exactly one sentinel.
    items = _drain(q)
    assert items == [None]


@pytest.mark.asyncio
async def test_unsubscribe_is_idempotent() -> None:
    """Calling ``unsubscribe`` for an already-removed queue is a no-op.

    Race: ``aclose`` happens at the same time as a WebSocket
    disconnect. The disconnect handler calls ``unsubscribe`` after
    ``aclose`` already cleared the subscriber list. We must not raise
    ``ValueError`` from ``list.remove``.
    """
    hub = WebSocketHubSink(replay_buffer_size=4, subscriber_queue_size=4)
    q = await hub.subscribe()
    await hub.unsubscribe(q)
    await hub.unsubscribe(q)  # must not raise


@pytest.mark.asyncio
async def test_late_subscriber_after_aclose_drains_replay_then_sentinel() -> None:
    """A subscriber arriving *after* ``aclose`` still sees the replay buffer.

    This is the contract that lets a refresh-after-finish render the
    full session in the live page — even though the broker is gone,
    the hub's replay buffer + closed sentinel give the consumer a
    bounded, clean iteration.
    """
    hub = WebSocketHubSink(replay_buffer_size=4, subscriber_queue_size=4)

    await hub.handle(_session_start("done-run"))
    await hub.handle(_output_event("hi"))
    await hub.handle(_session_end())
    await hub.aclose()

    # Late subscribe — happens entirely after close.
    q = await hub.subscribe()
    items = _drain(q)
    kinds = [p["kind"] if p is not None else None for p in items]
    assert kinds == ["session_start", "output_chunk", "session_end", None]


# ===========================================================================
# stream_session iterator contract
# ===========================================================================


@pytest.mark.asyncio
async def test_stream_session_yields_replay_then_terminates_on_close() -> None:
    """``stream_session`` yields every payload then exits cleanly on the sentinel.

    We bolt a real :class:`WebSocketHubSink` onto a stub session so
    we don't drag in ``ExecutionEngine``: ``stream_session`` only
    touches ``session.hub``.
    """
    hub = WebSocketHubSink(replay_buffer_size=8, subscriber_queue_size=8)

    # Pre-load three events, then close the hub. The iterator must
    # drain all three and then return without yielding the sentinel.
    await hub.handle(_session_start("s"))
    await hub.handle(_output_event("hello"))
    await hub.handle(_session_end())
    await hub.aclose()

    # ``RunSession`` has type hints but slots only enforce attribute
    # names, so a duck-typed stub works for ``stream_session``'s
    # purposes (it only reads ``session.hub``).
    session = _make_stub_session(hub=hub)

    payloads: list[dict[str, Any]] = []
    async for payload in stream_session(session):
        payloads.append(payload)

    assert [p["kind"] for p in payloads] == [
        "session_start",
        "output_chunk",
        "session_end",
    ]
    # ``stream_session`` calls ``unsubscribe`` in its ``finally``;
    # confirm by attempting to subscribe a fresh consumer and
    # checking we still receive the replay (no leaked queues).
    fresh_q = await hub.subscribe()
    fresh = _drain(fresh_q)
    assert fresh[-1] is None  # closed-hub sentinel still delivered


# ===========================================================================
# Stubs for RunRegistry tests
# ===========================================================================


class _StubBroker:
    """Stand-in for ``EventBroker`` recording ``aclose`` calls.

    Only ``aclose`` is consulted by ``_cancel_session``; everything
    else on the broker is irrelevant for shutdown tests.
    """

    def __init__(self, *, raise_on_aclose: bool = False) -> None:
        self.aclose_called = False
        self._raise = raise_on_aclose

    async def aclose(self) -> None:
        self.aclose_called = True
        if self._raise:
            raise RuntimeError("simulated broker close failure")


class _StubPool:
    """Stand-in for ``ConnectionPool`` recording ``close`` calls."""

    def __init__(self, *, raise_on_close: bool = False) -> None:
        self.close_called = False
        self._raise = raise_on_close

    async def close(self) -> None:
        self.close_called = True
        if self._raise:
            raise RuntimeError("simulated pool close failure")


def _make_stub_session(
    *,
    session_id: str = "sid",
    hub: WebSocketHubSink | None = None,
    broker: _StubBroker | None = None,
    pool: _StubPool | None = None,
    task: asyncio.Task[Any] | None = None,
) -> RunSession:
    """Build a ``RunSession`` from minimal duck-typed stubs.

    Dataclass slots constrain attribute *names* (so we can't add
    extras) but not the *types* of assigned values, so ``broker`` /
    ``pool`` / ``log_sink`` can be any object that satisfies the
    operations the code under test actually calls.
    """
    if task is None:
        # A trivial already-completed task: ``_cancel_session`` will
        # see ``done()`` and skip the cancel/await branch.
        async def _noop() -> None:
            return None

        task = asyncio.create_task(_noop())
        # Ensure done() before the test inspects the session.
        # Caller can ``await asyncio.sleep(0)`` if it needs the
        # done-callback machinery to have fired.
    return RunSession(
        session_id=session_id,
        label="t",
        devices=("r1",),
        commands=("show ver",),
        started_at=0.0,
        started_wall=0.0,
        hub=hub if hub is not None else WebSocketHubSink(),
        pool=pool if pool is not None else _StubPool(),  # type: ignore[arg-type]
        broker=broker if broker is not None else _StubBroker(),  # type: ignore[arg-type]
        log_sink=object(),  # type: ignore[arg-type]
        task=task,
    )


# ===========================================================================
# RunRegistry — basic CRUD
# ===========================================================================


@pytest.mark.asyncio
async def test_registry_register_get_list_remove_round_trip() -> None:
    """Registry round-trips the same RunSession through register/get/list/remove.

    Smoke test for the dict + lock plumbing that backs every web
    route's session lookup.
    """
    registry = RunRegistry()
    session = _make_stub_session(session_id="abc")
    await asyncio.sleep(0)  # let the noop task complete

    await registry.register(session)
    assert (await registry.get("abc")) is session
    listing = await registry.list()
    assert [s.session_id for s in listing] == ["abc"]

    removed = await registry.remove("abc")
    assert removed is session
    assert (await registry.get("abc")) is None
    # Removing again is a clean None.
    assert (await registry.remove("abc")) is None


# ===========================================================================
# RunRegistry — aclose / cancellation
# ===========================================================================


@pytest.mark.asyncio
async def test_aclose_cancels_in_flight_task_and_closes_resources() -> None:
    """``aclose`` cancels still-running tasks then closes broker + pool."""
    started = asyncio.Event()

    async def _runs_until_cancelled() -> None:
        started.set()
        await asyncio.Event().wait()  # blocks forever

    task = asyncio.create_task(_runs_until_cancelled())
    await started.wait()  # ensure the task is actually scheduled

    broker = _StubBroker()
    pool = _StubPool()
    session = _make_stub_session(broker=broker, pool=pool, task=task)

    registry = RunRegistry()
    await registry.register(session)

    await registry.aclose()

    # Task was cancelled.
    assert task.cancelled() or task.done()
    # Broker + pool both torn down.
    assert broker.aclose_called
    assert pool.close_called
    # Registry is empty after aclose.
    assert (await registry.list()) == []


@pytest.mark.asyncio
async def test_aclose_swallows_broker_failure_and_still_closes_pool() -> None:
    """A failure in ``broker.aclose`` must not skip ``pool.close``.

    This is the documented invariant: cleanup paths log and continue
    so a single misbehaving sink can't leak the SSH connection pool
    on shutdown.
    """
    broker = _StubBroker(raise_on_aclose=True)
    pool = _StubPool()

    # Use an already-done task so _cancel_session goes straight to
    # the broker/pool cleanup path.
    async def _done() -> None:
        return None

    task = asyncio.create_task(_done())
    await asyncio.sleep(0)
    assert task.done()

    session = _make_stub_session(broker=broker, pool=pool, task=task)
    registry = RunRegistry()
    await registry.register(session)

    # Must not raise even though broker.aclose blew up.
    await registry.aclose()

    assert broker.aclose_called
    assert pool.close_called  # the headline assertion


@pytest.mark.asyncio
async def test_aclose_continues_to_next_session_after_one_fails() -> None:
    """One session's cleanup error doesn't abort cleanup of the others.

    The lifespan can have several concurrent runs in flight at
    shutdown time. We must not let a single broken sink leak the
    other sessions' pools.
    """
    pool_a = _StubPool()
    pool_b = _StubPool()

    async def _done() -> None:
        return None

    task_a = asyncio.create_task(_done())
    task_b = asyncio.create_task(_done())
    await asyncio.sleep(0)

    session_a = _make_stub_session(
        session_id="a",
        broker=_StubBroker(raise_on_aclose=True),  # simulates failure
        pool=pool_a,
        task=task_a,
    )
    session_b = _make_stub_session(
        session_id="b",
        broker=_StubBroker(),
        pool=pool_b,
        task=task_b,
    )

    registry = RunRegistry()
    await registry.register(session_a)
    await registry.register(session_b)

    await registry.aclose()

    # Both pools were closed, despite session_a's broker failure.
    assert pool_a.close_called
    assert pool_b.close_called
    assert (await registry.list()) == []
