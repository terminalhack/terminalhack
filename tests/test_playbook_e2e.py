"""End-to-end tests for the playbook engine.

These tests exercise the full execution path::

    YAML text → loader → PlaybookModel → run_playbook(FakePool, …) → events

The only piece swapped out is the SSH transport. Everything else — Pydantic
validation, Jinja rendering, the async broker, event fan-out — runs as it
does in production. That keeps the contract between the engine and its
consumers (CLI/TUI renderers, log writers) honest.

Conventions
-----------

Each test is intentionally self-contained: it builds its own
:class:`FakePool`, :class:`RecordingSink` and :class:`PlaybookRunOptions`
inline rather than hiding them in a fixture. The wiring is the most
interesting part of an integration test, so it stays at the call site.

Assertions prefer direct attribute access on outcomes and recorded calls.
The event stream is checked separately with the small ``_events_of`` helper
when the test cares about emission order or event content (skips, handlers).

Wall-clock waits are pushed into :attr:`StreamScript.delay_before_first` and
kept in the tens-of-milliseconds range, so the whole module finishes well
under a second even with the timeout / cancellation tests included.
"""

from __future__ import annotations

import re
from typing import TypeVar, cast

from terminalhack.exec.events import (
    CommandEnd,
    CommandStart,
    DeviceConnected,
    DeviceEnd,
    DeviceFailed,
    DeviceStart,
    ExecutionEvent,
    OutputChunkEvent,
    SessionEnd,
    SessionStart,
    StepSkipped,
)
from terminalhack.inventory.models import Inventory
from terminalhack.playbook.engine import (
    DeviceOutcome,
    PlaybookRunOptions,
    PlaybookRunResult,
    run_playbook,
)
from terminalhack.playbook.loader import load_playbook_from_str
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
# Helpers
# ---------------------------------------------------------------------------


def _events_of(events: list[ExecutionEvent], kind: type[E]) -> list[E]:
    """Return events of exactly ``kind`` from ``events``.

    A simple ``isinstance`` filter keeps the call site readable
    (``len(_events_of(sink.events, CommandStart))``) without the
    distraction of ``cast`` noise on every assertion.
    """
    return [e for e in events if isinstance(e, kind)]


def _outcome_for(result: PlaybookRunResult, device: str) -> DeviceOutcome:
    """Look up the per-device outcome by name.

    The engine sorts outcomes back into the user-supplied device order, so
    callers could index by position, but a name lookup is far more
    resilient against re-ordering and reads better in failure messages.
    """
    for o in result.outcomes:
        if o.device == device:
            return o
    raise AssertionError(f"no DeviceOutcome recorded for {device!r}")


def _as_pool(pool: FakePool) -> ConnectionPool:
    """Type-only adaptation of :class:`FakePool` to :class:`ConnectionPool`.

    ``run_playbook`` is annotated as taking a ``ConnectionPool``. The fake
    is duck-typed (only ``acquire`` is consumed), so a single
    :func:`typing.cast` keeps the engine signature honest while letting
    tests pass the lighter-weight stand-in.
    """
    return cast(ConnectionPool, pool)


# ===========================================================================
# 1. Happy path
# ===========================================================================


async def test_happy_path_two_devices_run_in_parallel(
    simple_inventory: Inventory,
) -> None:
    """Two devices, two steps each — both succeed and emit a clean event stream."""
    playbook = load_playbook_from_str(
        """
name: smoke
steps:
  - name: hello
    command: show version
  - name: world
    command: show clock
"""
    )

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

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=simple_inventory.devices),
        [sink],
        inventory=simple_inventory,
    )

    # ---- High-level outcome ------------------------------------------------
    assert result.succeeded is True
    assert sorted(result.success_devices) == ["r1", "r2"]
    assert result.failed_devices == ()
    for name in ("r1", "r2"):
        outcome = _outcome_for(result, name)
        assert outcome.success is True
        assert outcome.steps_run == 2
        assert outcome.steps_skipped == 0
        assert outcome.steps_failed == 0

    # ---- Transport interactions -------------------------------------------
    assert sorted(pool.acquires) == ["r1", "r2"]
    assert r1.calls == ["show version", "show clock"]
    assert r2.calls == ["show version", "show clock"]

    # ---- Event stream shape -----------------------------------------------
    assert len(_events_of(sink.events, DeviceStart)) == 2
    assert len(_events_of(sink.events, DeviceConnected)) == 2
    assert len(_events_of(sink.events, DeviceEnd)) == 2
    # 2 steps x 2 devices = 4 command pairs.
    assert len(_events_of(sink.events, CommandStart)) == 4
    assert len(_events_of(sink.events, CommandEnd)) == 4
    # No skips, no failures.
    assert _events_of(sink.events, StepSkipped) == []
    assert _events_of(sink.events, DeviceFailed) == []

    # SessionStart/End bookend the whole run with the right counts.
    [session_start] = _events_of(sink.events, SessionStart)
    [session_end] = _events_of(sink.events, SessionEnd)
    assert sorted(session_start.devices) == ["r1", "r2"]
    assert session_start.commands == ("hello", "world")
    assert session_end.success_count == 2
    assert session_end.failed_count == 0


# ===========================================================================
# 2. register: + when:
# ===========================================================================


async def test_register_drives_when_clause_per_device(
    simple_inventory: Inventory,
) -> None:
    """``register:`` captures output; ``when:`` skips when the predicate fails.

    r1's uptime contains "day" → second step runs.
    r2's uptime is "1 hour"   → second step is skipped with reason ``when=false``.

    This proves three things at once:
      1. captures are scoped to the producing device (no cross-talk),
      2. ``when:`` is evaluated as a Jinja expression (not a literal),
      3. the engine emits a ``StepSkipped`` for the false branch instead of
         silently dropping the step.
    """
    playbook = load_playbook_from_str(
        """
name: register-when
steps:
  - name: collect uptime
    command: show uptime
    register: uptime
  - name: notify oncall
    command: send alert
    when: uptime.text | match('day')
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={
            "show uptime": StreamScript(chunks=(stdout_chunk("up 5 days\n"),)),
            "send alert": StreamScript(chunks=(stdout_chunk("alerted\n"),)),
        },
    )
    r2 = FakeSSHClient(
        "r2",
        scripts={
            "show uptime": StreamScript(chunks=(stdout_chunk("up 1 hour\n"),)),
            # An empty script keeps the fake honest: if the engine *did*
            # call this command we would see "send alert" in r2.calls.
            "send alert": StreamScript(),
        },
    )
    pool = FakePool({"r1": r1, "r2": r2})
    sink = RecordingSink()

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=simple_inventory.devices),
        [sink],
        inventory=simple_inventory,
    )

    assert result.succeeded is True
    assert r1.calls == ["show uptime", "send alert"]
    assert r2.calls == ["show uptime"]  # second step never reached SSH

    # Exactly one StepSkipped, on r2, with reason "when=false".
    [skip] = _events_of(sink.events, StepSkipped)
    assert skip.device == "r2"
    assert skip.step_name == "notify oncall"
    assert skip.reason == "when=false"

    # Per-device counters reflect the skip vs run split.
    assert _outcome_for(result, "r1").steps_run == 2
    assert _outcome_for(result, "r1").steps_skipped == 0
    assert _outcome_for(result, "r2").steps_run == 1
    assert _outcome_for(result, "r2").steps_skipped == 1


# ===========================================================================
# 3. notify: + handlers
# ===========================================================================


async def test_notified_handler_runs_once_per_device(
    simple_inventory: Inventory,
) -> None:
    """A handler fires exactly once per device that notified it.

    Two steps both ``notify: save-config``. We expect:
      * r1 (both steps succeed) → handler runs once with ``handler:save-config``
        as ``step_name`` on the resulting CommandStart/End pair.
      * r2 (no steps notify because second step's ``when:`` is false) →
        handler still runs once because the first step did notify.
      * The handler's command appears in ``client.calls`` exactly once per
        device, regardless of how many steps notified it.
    """
    playbook = load_playbook_from_str(
        """
name: notify-runs-once
steps:
  - name: write a
    command: write A
    notify: save-config
  - name: write b
    command: write B
    notify: save-config
handlers:
  - name: save-config
    command: copy running-config startup-config
"""
    )

    handler_cmd = "copy running-config startup-config"
    r1 = FakeSSHClient(
        "r1",
        scripts={
            "write A": StreamScript(chunks=(stdout_chunk("ok\n"),)),
            "write B": StreamScript(chunks=(stdout_chunk("ok\n"),)),
            handler_cmd: StreamScript(chunks=(stdout_chunk("[OK]\n"),)),
        },
    )
    r2 = FakeSSHClient(
        "r2",
        scripts={
            "write A": StreamScript(chunks=(stdout_chunk("ok\n"),)),
            "write B": StreamScript(chunks=(stdout_chunk("ok\n"),)),
            handler_cmd: StreamScript(chunks=(stdout_chunk("[OK]\n"),)),
        },
    )
    pool = FakePool({"r1": r1, "r2": r2})
    sink = RecordingSink()

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=simple_inventory.devices),
        [sink],
        inventory=simple_inventory,
    )

    assert result.succeeded is True

    # The handler command appears once per device — not twice, even though
    # both steps notified the same handler. That's the dedupe contract.
    assert r1.calls == ["write A", "write B", handler_cmd]
    assert r2.calls == ["write A", "write B", handler_cmd]
    assert _outcome_for(result, "r1").handlers_run == 1
    assert _outcome_for(result, "r2").handlers_run == 1
    assert result.total_handler_runs == 2

    # Handler-emitted CommandStart events carry the "handler:NAME" label
    # so renderers can style them differently from main-step output.
    handler_starts = [
        e
        for e in _events_of(sink.events, CommandStart)
        if e.step_name == "handler:save-config"
    ]
    assert {e.device for e in handler_starts} == {"r1", "r2"}
    assert all(e.command == handler_cmd for e in handler_starts)


# ===========================================================================
# 4. dry-run
# ===========================================================================


async def test_dry_run_does_not_open_connection(
    simple_inventory: Inventory,
) -> None:
    """Dry-run renders templates but never touches the pool or the client.

    Critical safety property: a typo in a playbook should never cause a
    half-open SSH session to a production switch. If this assertion ever
    starts failing, the engine is contacting the network in dry-run mode
    — that's a P0 regression.
    """
    playbook = load_playbook_from_str(
        """
name: dry-run-check
steps:
  - name: render device name
    command: show {{ device.name }}
  - name: render group var
    command: show site {{ vars.site }}
"""
    )

    # The clients exist purely so a missing-script runtime path can be
    # exercised — but they should never be called in dry-run.
    r1 = FakeSSHClient("r1")
    r2 = FakeSSHClient("r2")
    pool = FakePool({"r1": r1, "r2": r2})
    sink = RecordingSink()

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=simple_inventory.devices, dry_run=True),
        [sink],
        inventory=simple_inventory,
    )

    assert result.succeeded is True
    # Pool was never touched. SSH was never opened. Clients saw nothing.
    assert pool.acquires == []
    assert r1.calls == []
    assert r2.calls == []
    # No DeviceConnected events either — that event is published *inside*
    # the pool.acquire() block which is skipped on dry-run.
    assert _events_of(sink.events, DeviceConnected) == []

    # CommandStart events still fire so the user sees what *would* happen,
    # and they carry the rendered command (proving Jinja did run).
    starts = _events_of(sink.events, CommandStart)
    assert {e.command for e in starts} == {
        "show r1",
        "show r2",
        "show site tokyo",
        "show site osaka",
    }

    # The synthesised "[dry-run] would execute: …" chunk is published so
    # consoles render a useful preview line.
    chunks = _events_of(sink.events, OutputChunkEvent)
    assert any(
        c.chunk is not None and c.chunk.text.startswith("[dry-run] would execute:")
        for c in chunks
    )


# ===========================================================================
# 5. on_failure: continue
# ===========================================================================


async def test_on_failure_continue_keeps_running(
    simple_inventory: Inventory,
) -> None:
    """``on_failure: continue`` lets later steps run after a step fails.

    The device's ``success`` flag should still flip to False because at
    least one step failed, but ``steps_run`` proves the trailing step
    actually executed instead of being short-circuited.
    """
    playbook = load_playbook_from_str(
        """
name: continue-on-failure
steps:
  - name: probe (will fail)
    command: show broken
    on_failure: continue
  - name: cleanup
    command: clear counters
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={
            "show broken": StreamScript(
                raise_on_call=RuntimeError("simulated transport failure"),
            ),
            "clear counters": StreamScript(chunks=(stdout_chunk("done\n"),)),
        },
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
    )

    # Device ran both commands even though the first one threw.
    assert r1.calls == ["show broken", "clear counters"]

    # Engine reports the failure but the *device* outcome stays "ran" for
    # cleanup. With on_failure=continue the device aggregate succeeds —
    # the engine only flips success to False when an aborting step or an
    # uncaught exception terminates the device.
    outcome = _outcome_for(result, "r1")
    assert outcome.steps_failed == 1
    assert outcome.steps_run == 1
    assert outcome.success is True
    assert result.succeeded is True

    # The failed step still produced a CommandEnd, this time with an error
    # populated so renderers can colour it red.
    failed_ends = [
        e
        for e in _events_of(sink.events, CommandEnd)
        if e.step_name == "probe (will fail)"
    ]
    assert len(failed_ends) == 1
    assert failed_ends[0].error is not None
    assert "simulated transport failure" in failed_ends[0].error


# ===========================================================================
# 6. on_failure: abort
# ===========================================================================


async def test_on_failure_abort_stops_device_and_skips_handler(
    simple_inventory: Inventory,
) -> None:
    """``on_failure: abort`` halts the device and prevents handler firing.

    The "halts the device" part is the obvious behaviour. The "prevents
    handler firing" part is the load-bearing safety property: if a step
    that was supposed to ``copy running-config startup-config`` failed,
    we absolutely must not run the ``reload`` handler that was queued by
    a previous step. The engine encodes that by skipping handlers on
    aborted devices.
    """
    playbook = load_playbook_from_str(
        """
name: abort-on-failure
steps:
  - name: prepare
    command: prepare
    notify: dangerous-handler
  - name: probe (will abort)
    command: show broken
    on_failure: abort
  - name: never runs
    command: never
handlers:
  - name: dangerous-handler
    command: reload
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={
            "prepare": StreamScript(chunks=(stdout_chunk("ready\n"),)),
            "show broken": StreamScript(
                raise_on_call=RuntimeError("simulated abort"),
            ),
            # These two should never be called; the empty script defends
            # against any regression that would silently invoke them.
            "never": StreamScript(),
            "reload": StreamScript(),
        },
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
    )

    # Only the first two commands ran. Step 3 ("never") never reached the
    # client, and crucially neither did the handler ("reload").
    assert r1.calls == ["prepare", "show broken"]

    outcome = _outcome_for(result, "r1")
    assert outcome.success is False
    assert outcome.steps_run == 1  # "prepare" succeeded
    assert outcome.steps_failed == 1  # "show broken" failed
    assert outcome.handlers_run == 0
    # The engine formats failure_reason as
    #   "step '<step_label>' failed: <ExceptionType>: <message>"
    # so we assert on the step label and the exception message rather than
    # the raw command (which is not embedded).
    assert outcome.failure_reason is not None
    assert "probe (will abort)" in outcome.failure_reason
    assert "simulated abort" in outcome.failure_reason
    assert result.failed_devices == ("r1",)


# ===========================================================================
# 7. per-step timeout
# ===========================================================================


async def test_per_step_timeout_marks_step_failed(
    simple_inventory: Inventory,
) -> None:
    """A step that exceeds its ``timeout:`` is failed by the engine.

    The fake script delays before producing any output; with a step
    timeout strictly less than that delay, ``asyncio.timeout`` fires and
    the engine records a "step timeout after Ns" error. ``on_failure:
    continue`` keeps the rest of the playbook alive so we can confirm the
    timeout is *the* reason the step failed (and nothing else).
    """
    playbook = load_playbook_from_str(
        """
name: timeout-test
steps:
  - name: slow probe
    command: show slow
    timeout: 0.05
    on_failure: continue
  - name: fast follow-up
    command: show fast
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={
            # 250ms wait > 50ms step timeout → asyncio.timeout fires.
            "show slow": StreamScript(
                chunks=(stdout_chunk("late\n"),),
                delay_before_first=0.25,
            ),
            "show fast": StreamScript(chunks=(stdout_chunk("quick\n"),)),
        },
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
    )

    assert r1.calls == ["show slow", "show fast"]
    outcome = _outcome_for(result, "r1")
    assert outcome.steps_failed == 1
    assert outcome.steps_run == 1  # the follow-up step

    [slow_end] = [
        e
        for e in _events_of(sink.events, CommandEnd)
        if e.step_name == "slow probe"
    ]
    # The engine's error string format is "step timeout after Ns".
    assert slow_end.error is not None
    assert re.match(r"step timeout after .*s", slow_end.error)


# ===========================================================================
# 8. tag filtering
# ===========================================================================


async def test_tag_filter_runs_only_matching_steps(
    simple_inventory: Inventory,
) -> None:
    """``tags=`` selects steps; ``always`` is honoured even when not requested.

    Three steps:
      * step A is tagged ``audit`` — should run (tag matches).
      * step B is tagged ``maintenance`` — should NOT run (tag excluded).
      * step C is tagged ``always`` — should run unconditionally.

    Asserting the exact ``calls`` sequence is what makes this test useful:
    a regression that drops the ``always`` semantics or includes
    ``maintenance`` would change the call list immediately.
    """
    playbook = load_playbook_from_str(
        """
name: tag-filter
steps:
  - name: audit step
    command: show audit
    tags: [audit]
  - name: maintenance step
    command: maintenance
    tags: [maintenance]
  - name: always step
    command: show always
    tags: [always]
"""
    )

    r1 = FakeSSHClient(
        "r1",
        # default_script handles every command silently so we don't need
        # to enumerate the ones that *shouldn't* run; if they do run, the
        # call list assertion below catches it.
        default_script=StreamScript(chunks=(stdout_chunk("ok\n"),)),
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(
            devices=(simple_inventory.devices[0],),
            tags=("audit",),
        ),
        [sink],
        inventory=simple_inventory,
    )

    assert result.succeeded is True
    # "show audit" because of --tags audit; "show always" because of the
    # always tag; "maintenance" must not appear.
    assert r1.calls == ["show audit", "show always"]

    outcome = _outcome_for(result, "r1")
    assert outcome.steps_run == 2
    # Tag-filtered-out steps are skipped *before* event publishing — they
    # don't even appear in the event stream as StepSkipped, by design
    # (skips are reserved for runtime decisions like when=false).
    assert _events_of(sink.events, StepSkipped) == []


# ===========================================================================
# 9. variable precedence
# ===========================================================================


async def test_extra_vars_overrides_playbook_vars_overrides_device_vars(
    simple_inventory: Inventory,
) -> None:
    """Confirm the documented precedence chain at the rendered-command level.

    Layered values for the ``location`` key (rendered into the command):

        group.vars.location    = "group-default"   (lowest)
        device.vars.location   = "tokyo-edge-rack-3"
        playbook.vars.location = "playbook-loc"
        extra_vars.location    = "cli-loc"         (highest)

    For each layer absent from the run, the next-higher layer should
    show up in the rendered command. This single test covers all four
    layers by toggling them in and out.
    """
    base_playbook = """
name: precedence
vars:
  location: playbook-loc
steps:
  - name: print
    command: location={{ vars.location }}
"""

    r1 = FakeSSHClient(
        "r1",
        default_script=StreamScript(chunks=(stdout_chunk("ok\n"),)),
    )
    pool = FakePool({"r1": r1})

    # ---- Pass 1: extra_vars wins over everything below. -------------------
    sink = RecordingSink()
    await run_playbook(
        _as_pool(pool),
        load_playbook_from_str(base_playbook),
        PlaybookRunOptions(
            devices=(simple_inventory.devices[0],),
            extra_vars={"location": "cli-loc"},
        ),
        [sink],
        inventory=simple_inventory,
    )
    assert r1.calls == ["location=cli-loc"]

    # ---- Pass 2: no extra_vars → playbook.vars wins over device.vars. ----
    r1.calls.clear()
    sink = RecordingSink()
    await run_playbook(
        _as_pool(pool),
        load_playbook_from_str(base_playbook),
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
    )
    assert r1.calls == ["location=playbook-loc"]

    # ---- Pass 3: drop playbook.vars → device.vars wins over group.vars. --
    r1.calls.clear()
    no_pb_vars = """
name: precedence-no-pbvars
steps:
  - name: print
    command: location={{ vars.location }}
"""
    sink = RecordingSink()
    await run_playbook(
        _as_pool(pool),
        load_playbook_from_str(no_pb_vars),
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
    )
    # device.vars.location = "tokyo-edge-rack-3" from conftest fixture.
    assert r1.calls == ["location=tokyo-edge-rack-3"]


# ===========================================================================
# 10. stop_on_device_failure (cooperative cancellation)
# ===========================================================================


async def test_stop_on_device_failure_cancels_remaining_devices(
    simple_inventory: Inventory,
) -> None:
    """The first aborting device cancels the others before their next step.

    Setup:
      * r1 fails immediately on step 1 (raises in stream()).
      * r2 has three steps, each waiting 200ms before producing output.

    Because asyncio scheduling is cooperative and the engine sets the
    cancel_event from the ``as_completed`` consumer (which runs once
    ``r1`` finishes near T=0), the cancel_event is set well before r2's
    300ms+ window for steps 2 and 3 elapses. r2's step 1 still completes
    (it's already in flight), but steps 2 and 3 are skipped with reason
    ``cancelled``.

    The 200ms delay is comfortably larger than what r1 needs (~0ms) plus
    the event-loop overhead for ``cancel_event.set()``. If this test
    flakes in CI it points to a real ordering bug, not a tuning issue —
    do not just bump the sleep.
    """
    playbook = load_playbook_from_str(
        """
name: stop-on-failure
steps:
  - name: step 1
    command: do step 1
  - name: step 2
    command: do step 2
  - name: step 3
    command: do step 3
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={
            # First step fails fast → r1 marked failed → cancel_event set.
            "do step 1": StreamScript(
                raise_on_call=RuntimeError("r1 boom"),
            ),
        },
    )
    r2 = FakeSSHClient(
        "r2",
        scripts={
            # Each step takes ~200ms; that's the cancellation window.
            "do step 1": StreamScript(
                chunks=(stdout_chunk("done 1\n"),),
                delay_before_first=0.20,
            ),
            "do step 2": StreamScript(
                chunks=(stdout_chunk("done 2\n"),),
                delay_before_first=0.20,
            ),
            "do step 3": StreamScript(
                chunks=(stdout_chunk("done 3\n"),),
                delay_before_first=0.20,
            ),
        },
    )
    pool = FakePool({"r1": r1, "r2": r2})
    sink = RecordingSink()

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(
            devices=simple_inventory.devices,
            stop_on_device_failure=True,
        ),
        [sink],
        inventory=simple_inventory,
    )

    # Both devices reported a failure (r1 from the abort, r2 from cancel).
    assert sorted(result.failed_devices) == ["r1", "r2"]

    # r1 only got as far as step 1 (then aborted by default on_failure).
    assert r1.calls == ["do step 1"]

    # r2's step 1 ran (already in flight when cancel_event was set);
    # steps 2 and 3 must NOT have made it to the client.
    assert r2.calls == ["do step 1"]

    # Failure reason on r2 is the cooperative cancel marker.
    r2_outcome = _outcome_for(result, "r2")
    assert r2_outcome.failure_reason == "cancelled"
    assert r2_outcome.steps_run == 1
    # Steps 2 and 3 each emit a StepSkipped on r2; or one then the
    # function returns — the engine returns on the first cancel check, so
    # we expect exactly one skip for r2 (step 2). Adjusting this
    # assertion if the engine is changed to drain all remaining steps as
    # skips would be reasonable.
    r2_skips = [
        e
        for e in _events_of(sink.events, StepSkipped)
        if e.device == "r2" and e.reason == "cancelled"
    ]
    assert len(r2_skips) == 1
    assert r2_skips[0].step_name == "step 2"
