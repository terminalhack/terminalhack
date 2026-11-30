"""Integration tests for :class:`terminalhack.exec.engine.ExecutionEngine`.

The raw command-batch engine sits underneath both the ``terminalhack
run`` CLI and the web Run page. Until now its only coverage was the
indirect WebSocket happy-path test in ``tests/test_web_run.py``, which
makes regressions hard to localise. This module pins down the engine's
contract directly using the same ``tests._fakes`` SSH stand-ins the
playbook tests already rely on.

What this file pins down
------------------------

* The exact event sequence emitted for a successful run (``SessionStart``
  → per-device ``DeviceStart``/``DeviceConnected``/``CommandStart``/
  ``OutputChunkEvent``/``CommandEnd``/``DeviceEnd`` → ``SessionEnd``).
* Per-device serial command execution: command N+1 never starts before
  command N ends on the same device. Cisco devices in particular do not
  tolerate two parallel CLI sessions, so this is a hard correctness
  constraint, not a stylistic one.
* Inter-device parallelism is bounded by ``max_concurrency``. A value
  of 1 fully serialises devices; the default value lets independent
  devices overlap.
* ``stop_on_error`` cancels the remainder of the batch when a device
  fails. Devices already in flight see the cancel cooperatively
  (``CancelledError`` flows through to ``DeviceFailed``).
* ``stop_on_error=False`` (the default) lets a single device's failure
  pass without affecting siblings.
* Pool ``acquire`` failures are caught and reported as ``DeviceFailed``
  + ``DeviceEnd(success=False)`` rather than crashing the run.
* A caller-supplied ``ExecutionPlan.session_id`` is propagated into
  the ``SessionStart`` event and the returned ``ExecutionResult``.
  When omitted, the engine mints a fresh UUID hex. This pre-allocation
  contract is what lets the web Run page POST ``/run/start``, redirect
  the operator to ``/run/{sid}``, and rendezvous on a shared id.
* The ``ExecutionPlan`` and ``ExecutionEngine`` validators reject
  obviously broken inputs at construction time (empty device lists,
  whitespace-only commands, non-positive concurrency).
* The ``run_plan`` convenience wrapper fans out to every sink registered
  on the broker, and ``make_plan`` builds a plan from sequences with
  optional kwargs.

How the SSH layer is faked
--------------------------

We reuse :class:`tests._fakes.FakePool` and :class:`tests._fakes.FakeSSHClient`
exactly as the playbook tests do. Doing so means a regression in the
fake itself is caught by the entire integration test suite at once
rather than diverging into per-feature copies.

Wall-clock waits
----------------

Tests that need to assert on ordering across devices use small
``StreamScript.delay_before_first`` values (10-250 ms) so the whole
file finishes well under a second on a developer workstation. The
delays are sized by the same logic as ``test_playbook_e2e.py``: large
enough that ``cancel_event.set()`` definitely propagates before the
next command would have started, small enough not to slow the suite.
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import TypeVar, cast

import pytest

from terminalhack.errors import TerminalhackError
from terminalhack.exec.engine import (
    ExecutionEngine,
    ExecutionPlan,
    make_plan,
    run_plan,
)
from terminalhack.exec.events import (
    CommandEnd,
    CommandStart,
    DeviceConnected,
    DeviceEnd,
    DeviceFailed,
    DeviceStart,
    ExecutionEvent,
    SessionEnd,
    SessionStart,
)
from terminalhack.exec.sinks import EventBroker
from terminalhack.inventory.models import Device, Inventory
from terminalhack.ssh.pool import ConnectionPool

from ._fakes import (
    FakePool,
    FakeSSHClient,
    RecordingSink,
    StreamScript,
    stdout_chunk,
)

E = TypeVar("E", bound=ExecutionEvent)


# ---------------------------------------------------------------------------
# Local helpers
# ---------------------------------------------------------------------------


def _events_of(events: list[ExecutionEvent], kind: type[E]) -> list[E]:
    """Filter ``events`` by exact :class:`ExecutionEvent` subtype.

    Mirrors the helper in ``test_playbook_e2e.py``; duplicated locally
    so this module has no cross-file ``import`` dependency on a sibling
    test (importing test modules tends to surprise plugins that walk
    pytest's collection tree).
    """
    return [e for e in events if isinstance(e, kind)]


def _as_pool(pool: object) -> ConnectionPool:
    """Type-only cast: hand a duck-typed fake to an engine that wants a pool.

    The engine consumes only ``async with pool.acquire(device) as client:``;
    every other attribute on :class:`~terminalhack.ssh.pool.ConnectionPool`
    is unused. Keeping this cast at the test boundary lets the engine
    signature stay honest while the tests stay free of inheritance
    boilerplate.
    """
    return cast(ConnectionPool, pool)


# ---------------------------------------------------------------------------
# 1. Happy path event sequence
# ---------------------------------------------------------------------------


async def test_happy_path_emits_complete_event_sequence(
    simple_inventory: Inventory,
) -> None:
    """A two-device, two-command run emits the exact engine event vocabulary.

    This is the headline assertion: every consumer downstream (web JSON
    serializer, CLI renderer, on-disk log, sqlite indexer) treats this
    event vocabulary as the single source of truth, so any silent
    re-ordering or missing event class would surface here first.
    """
    r1 = FakeSSHClient(
        "r1",
        scripts={
            "show version": StreamScript(chunks=(stdout_chunk("IOS r1\n"),)),
            "show clock": StreamScript(chunks=(stdout_chunk("12:00 r1\n"),)),
        },
    )
    r2 = FakeSSHClient(
        "r2",
        scripts={
            "show version": StreamScript(chunks=(stdout_chunk("IOS r2\n"),)),
            "show clock": StreamScript(chunks=(stdout_chunk("12:00 r2\n"),)),
        },
    )
    pool = FakePool({"r1": r1, "r2": r2})
    sink = RecordingSink()

    plan = ExecutionPlan(
        devices=tuple(simple_inventory.devices),
        commands=("show version", "show clock"),
        label="smoke",
    )
    result = await run_plan(_as_pool(pool), plan, [sink])

    # ---- Aggregate result --------------------------------------------------
    assert result.succeeded is True
    assert sorted(result.success_devices) == ["r1", "r2"]
    assert result.failed_devices == ()
    assert result.duration_seconds >= 0.0

    # ---- Transport interactions -------------------------------------------
    # FakePool records the order acquires happened in. Both devices were
    # touched exactly once. Per-client call lists must match the plan's
    # command order verbatim — the engine guarantees serial per-device
    # execution.
    assert sorted(pool.acquires) == ["r1", "r2"]
    assert r1.calls == ["show version", "show clock"]
    assert r2.calls == ["show version", "show clock"]

    # ---- Lifecycle event counts -------------------------------------------
    assert len(_events_of(sink.events, DeviceStart)) == 2
    assert len(_events_of(sink.events, DeviceConnected)) == 2
    assert len(_events_of(sink.events, DeviceEnd)) == 2
    # 2 commands x 2 devices = 4 command pairs.
    assert len(_events_of(sink.events, CommandStart)) == 4
    assert len(_events_of(sink.events, CommandEnd)) == 4
    # No failures.
    assert _events_of(sink.events, DeviceFailed) == []

    # ---- SessionStart / SessionEnd bookend with right counts --------------
    [session_start] = _events_of(sink.events, SessionStart)
    [session_end] = _events_of(sink.events, SessionEnd)
    assert sorted(session_start.devices) == ["r1", "r2"]
    assert session_start.commands == ("show version", "show clock")
    assert session_start.label == "smoke"
    # Engine minted a fresh hex UUID because the plan didn't supply one.
    assert len(session_start.session_id) == 32
    assert int(session_start.session_id, 16) >= 0  # parseable as hex
    assert session_end.session_id == session_start.session_id
    assert session_end.success_count == 2
    assert session_end.failed_count == 0

    # All DeviceEnd events report success=True.
    assert all(e.success for e in _events_of(sink.events, DeviceEnd))


# ---------------------------------------------------------------------------
# 2. Per-device serial ordering
# ---------------------------------------------------------------------------


async def test_commands_run_sequentially_per_device(
    device_r1: Device,
) -> None:
    """Within one device, command N+1 starts only after command N ends.

    Cisco devices reject overlapping CLI sessions, so the engine must
    serialise commands per-device. We verify by reading the stream of
    ``CommandStart`` / ``CommandEnd`` events and asserting alternating
    structure ``(start_1, end_1, start_2, end_2, ...)``. Any interleaving
    bug (e.g. concurrent ``asyncio.gather`` over commands) would produce
    ``(start_1, start_2, end_1, end_2)`` and fail the check immediately.
    """
    r1 = FakeSSHClient(
        "r1",
        scripts={
            "first": StreamScript(
                chunks=(stdout_chunk("a\n"),),
                delay_before_first=0.05,
            ),
            "second": StreamScript(
                chunks=(stdout_chunk("b\n"),),
                delay_before_first=0.05,
            ),
            "third": StreamScript(chunks=(stdout_chunk("c\n"),)),
        },
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()

    plan = ExecutionPlan(
        devices=(device_r1,),
        commands=("first", "second", "third"),
    )
    await run_plan(_as_pool(pool), plan, [sink])

    # Filter command lifecycle events for r1 and check strict alternation.
    cmd_events = [
        e
        for e in sink.events
        if isinstance(e, (CommandStart, CommandEnd))
        and getattr(e, "device", None) == "r1"
    ]
    # 3 commands * 2 events each = 6 events total in alternating order.
    assert len(cmd_events) == 6
    expected_pattern = [
        ("command_start", "first"),
        ("command_end", "first"),
        ("command_start", "second"),
        ("command_end", "second"),
        ("command_start", "third"),
        ("command_end", "third"),
    ]
    actual_pattern = [(e.kind, e.command) for e in cmd_events]
    assert actual_pattern == expected_pattern


# ---------------------------------------------------------------------------
# 3. Inter-device parallelism honors max_concurrency
# ---------------------------------------------------------------------------


async def test_max_concurrency_one_serialises_devices(
    simple_inventory: Inventory,
) -> None:
    """``max_concurrency=1`` forces strict device-by-device execution.

    We script each device to sleep for 80 ms before its single chunk.
    With concurrency 1 the total wall time must be ≥ 160 ms (the sum);
    if the engine accidentally ran both in parallel the run would
    finish in ~80 ms. The 40 ms slack absorbs scheduling overhead
    without swallowing a real regression.
    """
    delay = 0.08
    r1 = FakeSSHClient(
        "r1",
        scripts={
            "show version": StreamScript(
                chunks=(stdout_chunk("r1\n"),),
                delay_before_first=delay,
            ),
        },
    )
    r2 = FakeSSHClient(
        "r2",
        scripts={
            "show version": StreamScript(
                chunks=(stdout_chunk("r2\n"),),
                delay_before_first=delay,
            ),
        },
    )
    pool = FakePool({"r1": r1, "r2": r2})
    sink = RecordingSink()

    plan = ExecutionPlan(
        devices=tuple(simple_inventory.devices),
        commands=("show version",),
    )
    started = time.monotonic()
    await run_plan(_as_pool(pool), plan, [sink], max_concurrency=1)
    elapsed = time.monotonic() - started

    # Strict serialisation → wall time ≥ 2*delay - small slack.
    assert elapsed >= 2 * delay - 0.02, (
        f"max_concurrency=1 should serialise devices "
        f"(elapsed={elapsed:.3f}, expected >= {2 * delay:.3f})"
    )
    # Both devices still ran exactly once.
    assert sorted(pool.acquires) == ["r1", "r2"]


async def test_devices_run_in_parallel_under_default_concurrency(
    simple_inventory: Inventory,
) -> None:
    """Independent devices overlap when concurrency permits.

    Same setup as the strict-serial test above but with the default
    ``max_concurrency`` (16). Both 80 ms delays should overlap, so the
    total wall time stays below 1.5x delay even with scheduling jitter.
    """
    delay = 0.08
    r1 = FakeSSHClient(
        "r1",
        scripts={
            "show version": StreamScript(
                chunks=(stdout_chunk("r1\n"),),
                delay_before_first=delay,
            ),
        },
    )
    r2 = FakeSSHClient(
        "r2",
        scripts={
            "show version": StreamScript(
                chunks=(stdout_chunk("r2\n"),),
                delay_before_first=delay,
            ),
        },
    )
    pool = FakePool({"r1": r1, "r2": r2})
    sink = RecordingSink()

    plan = ExecutionPlan(
        devices=tuple(simple_inventory.devices),
        commands=("show version",),
    )
    started = time.monotonic()
    await run_plan(_as_pool(pool), plan, [sink])
    elapsed = time.monotonic() - started

    # Parallel run must finish in well under 2*delay; we allow 1.5x to
    # absorb event-loop scheduling without becoming brittle.
    assert elapsed < 1.5 * delay, (
        f"default concurrency should overlap devices "
        f"(elapsed={elapsed:.3f}, expected < {1.5 * delay:.3f})"
    )


# ---------------------------------------------------------------------------
# 4. stop_on_error cancellation
# ---------------------------------------------------------------------------


async def test_stop_on_error_halts_subsequent_commands_on_siblings(
    simple_inventory: Inventory,
) -> None:
    """A failed device with ``stop_on_error=True`` halts pending commands.

    The raw :class:`ExecutionEngine` differs from the playbook engine:
    when ``stop_on_error`` triggers, sibling devices simply ``break`` out
    of their command loop and exit cleanly (``DeviceEnd(success=True)``).
    There is no "cancelled" failure marker like ``PlaybookEngine``
    produces — the proof of cancellation is the *absence* of subsequent
    commands on the wire, not a fail status on the sibling device.

    Setup:
      * r1 fails immediately on step 1 (``raise_on_call``).
      * r2 has three steps: step 1 takes ~100 ms, step 2 and 3 produce
        output that must never reach the wire if cancel is honored.

    By the time the parent's ``as_completed`` consumes r1's failure
    (T≈0) and sets ``cancel_event``, r2 is either still in the
    delay_before_first sleep for step 1 (case D below) or hasn't yet
    started its for-loop (case C). Either way step 2 must NOT be
    attempted.

    Race-tolerant assertions:
      * r1 ends in ``failed_devices`` (deterministic).
      * r2 ends in ``success_devices`` (always — the engine never
        marks broke-on-cancel as failure).
      * Neither "step 2" nor "step 3" appears on the r2 call log.

    A regression that ignores ``stop_on_error`` would let r2 work
    through all three commands; this test would catch that immediately
    via the call-log check.
    """
    r1 = FakeSSHClient(
        "r1",
        scripts={
            "step 1": StreamScript(raise_on_call=RuntimeError("r1 boom")),
        },
    )
    r2 = FakeSSHClient(
        "r2",
        scripts={
            # Just enough delay that r1 has time to fail and the parent
            # can set cancel_event before r2's loop can pick the next
            # command. Anything below ~30 ms gets risky on slower CI.
            "step 1": StreamScript(
                chunks=(stdout_chunk("r2 done\n"),),
                delay_before_first=0.10,
            ),
            "step 2": StreamScript(chunks=(stdout_chunk("never 2\n"),)),
            "step 3": StreamScript(chunks=(stdout_chunk("never 3\n"),)),
        },
    )
    pool = FakePool({"r1": r1, "r2": r2})
    sink = RecordingSink()

    plan = ExecutionPlan(
        devices=tuple(simple_inventory.devices),
        commands=("step 1", "step 2", "step 3"),
        stop_on_error=True,
    )
    result = await run_plan(_as_pool(pool), plan, [sink])

    # r1 deterministically failed.
    assert "r1" in result.failed_devices

    # The raw engine reports r2 as a success: it broke out of the
    # command loop cleanly, never raising an exception. (This is the
    # contract that distinguishes the raw engine from the playbook
    # layer's stop_on_device_failure semantics.)
    assert "r2" in result.success_devices

    # r1 reached step 1 once (then aborted before step 2 / 3).
    assert r1.calls == ["step 1"]

    # The headline assertion: cancel_event prevented any further
    # commands on r2. Step 1 may or may not have been called depending
    # on scheduler ordering, but step 2 and step 3 must not have run.
    assert "step 2" not in r2.calls, (
        f"stop_on_error did not halt r2 in time (r2.calls={r2.calls!r})"
    )
    assert "step 3" not in r2.calls

    # Exactly one DeviceFailed event, on r1.
    failed = _events_of(sink.events, DeviceFailed)
    assert len(failed) == 1
    assert failed[0].device == "r1"


async def test_independent_failure_does_not_affect_siblings(
    simple_inventory: Inventory,
) -> None:
    """Default ``stop_on_error=False`` lets each device succeed/fail alone.

    r1 raises on its only command, r2 succeeds normally. The engine
    must record one success and one failure with no cross-contamination.
    """
    r1 = FakeSSHClient(
        "r1",
        scripts={
            "show version": StreamScript(
                raise_on_call=RuntimeError("transport broke"),
            ),
        },
    )
    r2 = FakeSSHClient(
        "r2",
        scripts={
            "show version": StreamScript(chunks=(stdout_chunk("r2 ok\n"),)),
        },
    )
    pool = FakePool({"r1": r1, "r2": r2})
    sink = RecordingSink()

    plan = ExecutionPlan(
        devices=tuple(simple_inventory.devices),
        commands=("show version",),
    )
    result = await run_plan(_as_pool(pool), plan, [sink])

    # Disjoint partition: every device shows up in exactly one bucket.
    assert result.success_devices == ("r2",)
    assert result.failed_devices == ("r1",)
    assert result.succeeded is False  # any failure → False

    # r2 ran to completion; r1 still recorded its attempted call.
    assert r1.calls == ["show version"]
    assert r2.calls == ["show version"]

    # Exactly one DeviceFailed event, on r1.
    failed = _events_of(sink.events, DeviceFailed)
    assert len(failed) == 1
    assert failed[0].device == "r1"
    assert "transport broke" in failed[0].error
    assert failed[0].error_type == "RuntimeError"


# ---------------------------------------------------------------------------
# 5. Pool acquire failure
# ---------------------------------------------------------------------------


class _AcquireRaisingPool:
    """Fake pool whose ``acquire`` raises for a single named device.

    Lets us exercise the engine's transport-failure handling path
    without monkeypatching the real :class:`ConnectionPool`. Other
    devices fall through to the wrapped :class:`FakePool` so a single
    test run can mix "fails to connect" and "succeeds" in one batch.
    """

    def __init__(self, inner: FakePool, *, fail_for: str, error: BaseException) -> None:
        self._inner = inner
        self._fail_for = fail_for
        self._error = error
        self.acquires: list[str] = []

    @asynccontextmanager
    async def acquire(self, device: Device) -> AsyncIterator[FakeSSHClient]:
        self.acquires.append(device.name)
        if device.name == self._fail_for:
            # Raise before yielding, mimicking ``asyncssh`` connect timeouts.
            raise self._error
        async with self._inner.acquire(device) as client:
            yield client


async def test_pool_acquire_failure_marks_device_failed(
    simple_inventory: Inventory,
) -> None:
    """``pool.acquire`` raising is reported as ``DeviceFailed``.

    The engine must NOT crash the whole batch when one device's
    transport fails to connect. Other devices in the same plan should
    proceed normally.
    """
    r2_client = FakeSSHClient(
        "r2",
        scripts={"show": StreamScript(chunks=(stdout_chunk("ok\n"),))},
    )
    inner_pool = FakePool({"r2": r2_client})
    pool = _AcquireRaisingPool(
        inner_pool,
        fail_for="r1",
        error=ConnectionRefusedError("no route to host"),
    )
    sink = RecordingSink()

    plan = ExecutionPlan(
        devices=tuple(simple_inventory.devices),
        commands=("show",),
    )
    result = await run_plan(_as_pool(pool), plan, [sink])

    assert result.failed_devices == ("r1",)
    assert result.success_devices == ("r2",)

    # r1 never made it past acquire → no commands attempted on the wire.
    assert r2_client.calls == ["show"]

    # The DeviceFailed event carries the connect error.
    [failed] = _events_of(sink.events, DeviceFailed)
    assert failed.device == "r1"
    assert failed.error_type == "ConnectionRefusedError"
    assert "no route to host" in failed.error

    # DeviceEnd(success=False) for r1, DeviceEnd(success=True) for r2.
    ends = {e.device: e.success for e in _events_of(sink.events, DeviceEnd)}
    assert ends == {"r1": False, "r2": True}


# ---------------------------------------------------------------------------
# 6. Caller-supplied session_id contract
# ---------------------------------------------------------------------------


async def test_caller_supplied_session_id_is_propagated(
    device_r1: Device,
) -> None:
    """A non-empty ``plan.session_id`` overrides the engine's UUID minting.

    This contract is what makes the web Run page's atomic
    "POST /run/start → 303 → /run/{sid} → WS /ws/run/{sid}" flow
    possible: the registry pre-allocates the id, the engine uses that
    id when it emits ``SessionStart``, and the operator's browser
    starts subscribing before the engine finishes its first command.
    Breaking this contract would produce a stale-id race.
    """
    pre_allocated = "deadbeef" * 4  # 32 hex chars, looks like a UUID hex

    r1 = FakeSSHClient(
        "r1",
        scripts={"show version": StreamScript(chunks=(stdout_chunk("ok\n"),))},
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()

    plan = ExecutionPlan(
        devices=(device_r1,),
        commands=("show version",),
        session_id=pre_allocated,
    )
    result = await run_plan(_as_pool(pool), plan, [sink])

    assert result.session_id == pre_allocated
    [start] = _events_of(sink.events, SessionStart)
    [end] = _events_of(sink.events, SessionEnd)
    assert start.session_id == pre_allocated
    assert end.session_id == pre_allocated


async def test_blank_session_id_falls_back_to_uuid(
    device_r1: Device,
) -> None:
    """An empty ``plan.session_id`` triggers a fresh ``uuid4().hex`` mint.

    Preserves the historical contract for every callsite that doesn't
    care about pre-allocation (the CLI's ``terminalhack run`` path).
    """
    r1 = FakeSSHClient(
        "r1",
        scripts={"show version": StreamScript(chunks=(stdout_chunk("ok\n"),))},
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()

    plan = ExecutionPlan(devices=(device_r1,), commands=("show version",))
    assert plan.session_id == ""  # default

    result = await run_plan(_as_pool(pool), plan, [sink])

    # 32-character hex string, parseable as int.
    assert len(result.session_id) == 32
    int(result.session_id, 16)  # raises ValueError if not hex
    [start] = _events_of(sink.events, SessionStart)
    assert start.session_id == result.session_id


# ---------------------------------------------------------------------------
# 7. Validation: ExecutionPlan + ExecutionEngine constructors
# ---------------------------------------------------------------------------


def test_execution_plan_rejects_empty_devices() -> None:
    with pytest.raises(TerminalhackError, match="no devices"):
        ExecutionPlan(devices=(), commands=("show",))


def test_execution_plan_rejects_empty_commands(device_r1: Device) -> None:
    with pytest.raises(TerminalhackError, match="no commands"):
        ExecutionPlan(devices=(device_r1,), commands=())


@pytest.mark.parametrize("bad_command", ["", "   ", "\t\n"])
def test_execution_plan_rejects_blank_commands(
    device_r1: Device, bad_command: str
) -> None:
    """Whitespace-only commands cannot reach the SSH transport.

    A blank command would either no-op silently on the device (Cisco
    just shows a fresh prompt) or be interpreted as something dangerous
    by a custom shell. The plan validator catches it at construction
    time so the engine never has to defend against it.
    """
    with pytest.raises(TerminalhackError, match="non-empty"):
        ExecutionPlan(devices=(device_r1,), commands=("show version", bad_command))


@pytest.mark.parametrize("bad_concurrency", [0, -1, -100])
def test_execution_engine_rejects_non_positive_concurrency(
    bad_concurrency: int,
) -> None:
    """``max_concurrency`` must be ≥ 1; the semaphore would degenerate otherwise.

    A semaphore with value 0 would deadlock on the first ``acquire``;
    negative values are caught by ``asyncio.Semaphore`` itself but the
    engine surfaces a clearer ``TerminalhackError`` upstream.
    """
    pool = FakePool({})
    broker = EventBroker()
    with pytest.raises(TerminalhackError, match="max_concurrency"):
        ExecutionEngine(_as_pool(pool), broker, max_concurrency=bad_concurrency)


# ---------------------------------------------------------------------------
# 8. Convenience helpers: run_plan + make_plan
# ---------------------------------------------------------------------------


async def test_run_plan_fans_out_to_every_sink(
    device_r1: Device,
) -> None:
    """Every registered sink sees every event, in order.

    ``run_plan`` is a thin wiring helper but it owns the broker
    lifecycle (start, drain, close), so a regression here would silently
    drop events on multi-sink runs (CLI renderer + log writer +
    sqlite indexer is the production case).
    """
    r1 = FakeSSHClient(
        "r1",
        scripts={"show": StreamScript(chunks=(stdout_chunk("ok\n"),))},
    )
    pool = FakePool({"r1": r1})
    sink_a = RecordingSink()
    sink_b = RecordingSink()

    plan = ExecutionPlan(devices=(device_r1,), commands=("show",))
    result = await run_plan(_as_pool(pool), plan, [sink_a, sink_b])

    assert result.succeeded is True

    # Same event types in the same order for both sinks. We compare the
    # ``kind`` projection because the events themselves are not __eq__
    # aware enough to compare across instances safely (some carry
    # monotonic timestamps that drift).
    kinds_a = [e.kind for e in sink_a.events]
    kinds_b = [e.kind for e in sink_b.events]
    assert kinds_a == kinds_b
    assert kinds_a[0] == "session_start"
    assert kinds_a[-1] == "session_end"


def test_make_plan_builds_plan_from_sequences(device_r1: Device) -> None:
    """``make_plan`` is the no-tuples convenience wrapper for callers.

    Verifies the helper preserves device/command order, accepts list
    inputs (callers in CLI handlers tend to pass list comprehensions),
    and forwards keyword arguments verbatim.
    """
    plan = make_plan(
        [device_r1],
        ["show version", "show clock"],
        label="quick",
        stop_on_error=True,
        session_id="hex" * 11 + "0",  # 34 chars to demonstrate verbatim copy
    )
    assert plan.devices == (device_r1,)
    assert plan.commands == ("show version", "show clock")
    assert plan.label == "quick"
    assert plan.stop_on_error is True
    assert plan.session_id == "hex" * 11 + "0"


# ---------------------------------------------------------------------------
# 9. per_device_command_delay
# ---------------------------------------------------------------------------


async def test_per_device_command_delay_is_observed(
    device_r1: Device,
) -> None:
    """A non-zero ``per_device_command_delay`` adds wall time between commands.

    We script three nominally-instant commands and require the run to
    take at least ``2*delay`` (the two inter-command gaps). The lower
    bound has a small slack because the engine measures wall time, not
    sleep-duration only.
    """
    delay = 0.05
    r1 = FakeSSHClient(
        "r1",
        scripts={
            "a": StreamScript(chunks=(stdout_chunk("a\n"),)),
            "b": StreamScript(chunks=(stdout_chunk("b\n"),)),
            "c": StreamScript(chunks=(stdout_chunk("c\n"),)),
        },
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()

    plan = ExecutionPlan(
        devices=(device_r1,),
        commands=("a", "b", "c"),
        per_device_command_delay=delay,
    )
    started = time.monotonic()
    result = await run_plan(_as_pool(pool), plan, [sink])
    elapsed = time.monotonic() - started

    assert result.succeeded is True
    # 3 commands → 2 inter-command gaps. Allow generous overhead but
    # require the gaps to actually be present.
    assert elapsed >= 2 * delay - 0.02, (
        f"per_device_command_delay should add gaps "
        f"(elapsed={elapsed:.3f}, expected >= {2 * delay:.3f})"
    )
    assert r1.calls == ["a", "b", "c"]
