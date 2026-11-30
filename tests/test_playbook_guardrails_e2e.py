"""End-to-end tests for guardrail integration with the playbook engine.

These tests exercise the full execution path with guardrails wired in::

    YAML text → loader → PlaybookModel → run_playbook(FakePool, …, policy) → events

They complement two adjacent suites:

* ``test_playbook_e2e.py`` — engine *without* guardrails. Anything not
  about guardrail policy lives there (parallelism, dry-run, handlers,
  cancellation, etc.).
* ``test_guardrails_*.py`` — registry / policy / loader in isolation.
  Anything that doesn't need an engine lives there.

What this file owns is the *integration*: the per-step pre-check, the
:class:`GuardrailEvaluated` event emission, the synthesized failed
:class:`CapturedOutput` on a block, and the interaction with
``on_failure`` semantics, ``register``ed captures, and ``notify``
handlers.

Each test follows the same shape as ``test_playbook_e2e.py`` so the two
files read alike: build :class:`FakePool` + :class:`RecordingSink`
inline, run the playbook, then assert on (a) what hit the wire, (b) the
per-device :class:`DeviceOutcome`, and (c) the emitted event stream.
"""

from __future__ import annotations

from typing import TypeVar, cast

from terminalhack.exec.events import (
    CommandStart,
    ExecutionEvent,
    GuardrailEvaluated,
)
from terminalhack.guardrails.models import Guardrail, GuardrailSeverity
from terminalhack.guardrails.policy import GuardrailPolicy, GuardrailRegistry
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

    Same signature as the helper in ``test_playbook_e2e.py``; duplicated
    here on purpose to keep the test files independently readable
    (importing test helpers across files makes failure tracebacks much
    harder to follow).
    """
    return [e for e in events if isinstance(e, kind)]


def _outcome_for(result: PlaybookRunResult, device: str) -> DeviceOutcome:
    """Look up the per-device outcome by name."""
    for o in result.outcomes:
        if o.device == device:
            return o
    raise AssertionError(f"no DeviceOutcome recorded for {device!r}")


def _as_pool(pool: FakePool) -> ConnectionPool:
    """Type-only adapter: the engine only consumes ``pool.acquire``."""
    return cast(ConnectionPool, pool)


def _block_reload() -> Guardrail:
    """Canonical ``block`` rule: refuse ``reload`` on cisco_ios.

    Anchored at the start of the line so ``show reload-reason`` (a real
    Cisco command) doesn't false-trigger. Tests asserting on this rule
    name rely on ``cisco-ios-reload``.
    """
    return Guardrail(
        name="cisco-ios-reload",
        description="Refuse `reload` outright",
        pattern=r"^reload\b",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.BLOCK,
    )


def _confirm_erase() -> Guardrail:
    """Canonical ``confirm`` rule: gate ``erase startup-config`` on a callback."""
    return Guardrail(
        name="cisco-ios-erase-startup",
        description="Confirm before erasing startup-config",
        pattern=r"erase\s+startup-config\b",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.CONFIRM,
    )


def _policy(
    *rules: Guardrail,
    confirm: object = None,
) -> GuardrailPolicy:
    """Build a :class:`GuardrailPolicy` over ``rules`` with no bypass."""
    return GuardrailPolicy.from_registry(
        GuardrailRegistry(rules),
        confirm=confirm,  # type: ignore[arg-type]
    )


# ===========================================================================
# 1. No policy => engine behavior is byte-for-byte unchanged
# ===========================================================================


async def test_no_policy_emits_no_guardrail_events(
    simple_inventory: Inventory,
) -> None:
    """When no policy is wired, ``GuardrailEvaluated`` is never emitted.

    This pins the zero-overhead promise: existing sinks (built before
    the guardrail subsystem existed) will not suddenly start receiving
    an unfamiliar event kind. Regression here would silently change
    log/TUI output for every guardrail-disabled deployment.
    """
    playbook = load_playbook_from_str(
        """
name: no-policy
steps:
  - name: greet
    command: show version
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={"show version": StreamScript(chunks=(stdout_chunk("ok\n"),))},
    )
    r2 = FakeSSHClient(
        "r2",
        scripts={"show version": StreamScript(chunks=(stdout_chunk("ok\n"),))},
    )
    pool = FakePool({"r1": r1, "r2": r2})
    sink = RecordingSink()

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=simple_inventory.devices),
        [sink],
        inventory=simple_inventory,
        # guardrail_policy left as default None
    )

    assert result.succeeded is True
    assert _events_of(sink.events, GuardrailEvaluated) == []
    assert r1.calls == ["show version"]
    assert r2.calls == ["show version"]


# ===========================================================================
# 2. Allow-path: a rule is registered but doesn't match
# ===========================================================================


async def test_allow_emits_guardrail_event_before_command_start(
    simple_inventory: Inventory,
) -> None:
    """Allowed commands still get a ``GuardrailEvaluated`` for audit.

    Crucially, the event is emitted *before* ``CommandStart`` so log
    renderers can show the verdict next to the command line, not after
    the output has already scrolled past.
    """
    playbook = load_playbook_from_str(
        """
name: allow
steps:
  - name: harmless
    command: show clock
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={"show clock": StreamScript(chunks=(stdout_chunk("12:00\n"),))},
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()
    policy = _policy(_block_reload())

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
        guardrail_policy=policy,
    )

    assert result.succeeded is True
    assert r1.calls == ["show clock"]

    [ev] = _events_of(sink.events, GuardrailEvaluated)
    assert ev.outcome == "allow"
    assert ev.matches == ()
    assert ev.bypassed == ()
    assert ev.command == "show clock"
    assert ev.device == "r1"
    assert ev.step_name == "harmless"

    # The guardrail verdict must come before the CommandStart so a TUI
    # rendering line-by-line can prefix the command with its policy
    # status. Asserting on absolute index rather than just "appears" so
    # a future re-ordering regression fails loudly.
    g_index = sink.events.index(ev)
    [cs] = _events_of(sink.events, CommandStart)
    assert g_index < sink.events.index(cs)


# ===========================================================================
# 3. Block + on_failure=abort (default): step skipped, device aborts
# ===========================================================================


async def test_block_with_abort_skips_command_and_handlers(
    simple_inventory: Inventory,
) -> None:
    """A blocked step never touches the wire; subsequent steps + handlers stop.

    ``on_failure`` defaults to ``abort``, so the device run terminates
    at the blocked step. Critically, ``notify`` handlers also stop —
    half-applied state is dangerous, and ``write memory`` after a
    refused config push could persist garbage to startup-config.
    """
    playbook = load_playbook_from_str(
        """
name: block-abort
steps:
  - name: prep
    command: show version
  - name: dangerous
    command: reload
    notify: [save-config]
  - name: never-runs
    command: show clock
handlers:
  - name: save-config
    command: write memory
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={"show version": StreamScript(chunks=(stdout_chunk("ios\n"),))},
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()
    policy = _policy(_block_reload())

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
        guardrail_policy=policy,
    )

    # Only the prep command reached the wire. The blocked command,
    # the trailing step, and the notified handler are all suppressed.
    assert r1.calls == ["show version"]

    outcome = _outcome_for(result, "r1")
    assert outcome.success is False
    assert outcome.steps_run == 1  # "prep"
    assert outcome.steps_failed == 1  # "dangerous"
    assert outcome.handlers_run == 0
    assert outcome.failure_reason is not None
    assert "dangerous" in outcome.failure_reason
    assert "cisco-ios-reload" in outcome.failure_reason
    assert result.failed_devices == ("r1",)
    assert result.succeeded is False

    # Audit trail: allow for prep, block for dangerous. No third event
    # because never-runs was never reached.
    guardrail_events = _events_of(sink.events, GuardrailEvaluated)
    assert [e.outcome for e in guardrail_events] == ["allow", "block"]
    block_event = guardrail_events[1]
    assert block_event.command == "reload"
    assert block_event.step_name == "dangerous"
    assert [m.rule_name for m in block_event.matches] == ["cisco-ios-reload"]

    # No CommandStart for the blocked step or anything downstream of it,
    # including the notified handler.
    started_steps = {e.step_name for e in _events_of(sink.events, CommandStart)}
    assert "dangerous" not in started_steps
    assert "never-runs" not in started_steps
    assert "handler:save-config" not in started_steps


# ===========================================================================
# 4. Block + on_failure=continue: step skipped, run proceeds
# ===========================================================================


async def test_block_with_continue_skips_step_then_proceeds(
    simple_inventory: Inventory,
) -> None:
    """``on_failure: continue`` lets the engine recover after a block.

    Useful for "best-effort" cleanup playbooks where you want to try a
    risky operation but not let its refusal abandon the rest of the
    work (collecting diagnostics, etc.).
    """
    playbook = load_playbook_from_str(
        """
name: block-continue
steps:
  - name: dangerous
    command: reload
    on_failure: continue
  - name: cleanup
    command: show running-config
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={
            "show running-config": StreamScript(
                chunks=(stdout_chunk("conf\n"),)
            )
        },
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()
    policy = _policy(_block_reload())

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
        guardrail_policy=policy,
    )

    # `reload` was blocked but `show running-config` still executed.
    assert r1.calls == ["show running-config"]

    outcome = _outcome_for(result, "r1")
    # `continue` keeps device-level success True even with a failed step —
    # this matches the regular non-guardrail on_failure=continue behavior
    # tested in test_playbook_e2e.py.
    assert outcome.success is True
    assert outcome.steps_failed == 1
    assert outcome.steps_run == 1
    assert result.succeeded is True

    # No CommandStart for the blocked step, exactly one for the cleanup.
    started = {e.step_name for e in _events_of(sink.events, CommandStart)}
    assert started == {"cleanup"}


# ===========================================================================
# 5. Per-step bypass_guardrails: blocked rule is allowed for this step
# ===========================================================================


async def test_per_step_bypass_lets_blocked_command_run(
    simple_inventory: Inventory,
) -> None:
    """A step listing the rule name in ``bypass_guardrails`` proceeds.

    The audit event still records the would-be match in ``matches`` but
    surfaces the rule in ``bypassed`` so the operator can grep logs
    after the fact for "where did we deliberately allow a reload?".
    """
    playbook = load_playbook_from_str(
        """
name: bypass
steps:
  - name: planned-reload
    command: reload
    bypass_guardrails: [cisco-ios-reload]
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={"reload": StreamScript(chunks=(stdout_chunk("rebooting\n"),))},
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()
    policy = _policy(_block_reload())

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
        guardrail_policy=policy,
    )

    assert result.succeeded is True
    assert r1.calls == ["reload"]

    [ev] = _events_of(sink.events, GuardrailEvaluated)
    assert ev.outcome == "allow"
    assert ev.bypassed == ("cisco-ios-reload",)
    # The match itself is still recorded — bypass means "we saw it and
    # chose to allow", not "we were blind to it". Auditors comparing
    # bypass usage against rule activity rely on this distinction.
    assert [m.rule_name for m in ev.matches] == ["cisco-ios-reload"]


# ===========================================================================
# 6. Confirm callback approves: command runs with "(confirmed)" reason
# ===========================================================================


async def test_confirm_approved_runs_command(
    simple_inventory: Inventory,
) -> None:
    """A ``CONFIRM`` rule with an approving callback runs and tags the reason.

    The callback receives ``decision``, ``device``, and ``command`` as
    keyword args. The reason string includes ``(confirmed)`` so log
    consumers can distinguish "no rule fired" allow from "operator
    typed yes" allow.
    """
    playbook = load_playbook_from_str(
        """
name: confirm-yes
steps:
  - name: erase
    command: erase startup-config
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={
            "erase startup-config": StreamScript(
                chunks=(stdout_chunk("erased\n"),)
            )
        },
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()

    seen_devices: list[str] = []

    def approve(*, decision: object, device: str, command: str) -> bool:
        # Capture call args so the test can assert the engine forwards
        # the right context to the confirm callback.
        seen_devices.append(device)
        assert command == "erase startup-config"
        return True

    policy = _policy(_confirm_erase(), confirm=approve)

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
        guardrail_policy=policy,
    )

    assert result.succeeded is True
    assert r1.calls == ["erase startup-config"]
    assert seen_devices == ["r1"]

    [ev] = _events_of(sink.events, GuardrailEvaluated)
    assert ev.outcome == "allow"
    assert "(confirmed)" in ev.reason
    assert [m.rule_name for m in ev.matches] == ["cisco-ios-erase-startup"]


# ===========================================================================
# 7. Confirm callback declines: outcome flips to block
# ===========================================================================


async def test_confirm_declined_blocks_command(
    simple_inventory: Inventory,
) -> None:
    """A declining callback flips outcome to ``block`` and aborts the device."""
    playbook = load_playbook_from_str(
        """
name: confirm-no
steps:
  - name: erase
    command: erase startup-config
  - name: never
    command: show clock
"""
    )

    r1 = FakeSSHClient("r1")
    pool = FakePool({"r1": r1})
    sink = RecordingSink()

    def decline(*, decision: object, device: str, command: str) -> bool:
        return False

    policy = _policy(_confirm_erase(), confirm=decline)

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
        guardrail_policy=policy,
    )

    # Nothing reached the wire. Both the declined step and the trailing
    # "never" step are suppressed by the abort.
    assert r1.calls == []

    outcome = _outcome_for(result, "r1")
    assert outcome.success is False
    assert outcome.failure_reason is not None
    assert "erase" in outcome.failure_reason
    assert "(declined)" in outcome.failure_reason
    assert result.failed_devices == ("r1",)

    [ev] = _events_of(sink.events, GuardrailEvaluated)
    assert ev.outcome == "block"
    assert "(declined)" in ev.reason


# ===========================================================================
# 8. Confirm rule without a callback: safe-by-default escalation to block
# ===========================================================================


async def test_confirm_without_callback_escalates_to_block(
    simple_inventory: Inventory,
) -> None:
    """No callback configured → confirm becomes block (safe by default).

    Operationally: a CLI run with ``--no-prompt`` (or no TTY) should
    refuse confirm-tier commands rather than silently allowing them.
    The decision reason includes ``no confirm callback configured`` so
    the operator immediately understands what happened.
    """
    playbook = load_playbook_from_str(
        """
name: confirm-no-callback
steps:
  - name: erase
    command: erase startup-config
"""
    )

    r1 = FakeSSHClient("r1")
    pool = FakePool({"r1": r1})
    sink = RecordingSink()
    policy = _policy(_confirm_erase())  # no `confirm=` argument

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
        guardrail_policy=policy,
    )

    assert r1.calls == []
    outcome = _outcome_for(result, "r1")
    assert outcome.success is False
    assert outcome.failure_reason is not None
    assert "no confirm callback configured" in outcome.failure_reason

    [ev] = _events_of(sink.events, GuardrailEvaluated)
    assert ev.outcome == "block"
    assert "no confirm callback configured" in ev.reason


# ===========================================================================
# 9. Blocked step with `register`: downstream `when` can branch on `.failed`
# ===========================================================================


async def test_block_register_as_binds_failed_capture(
    simple_inventory: Inventory,
) -> None:
    """Block synthesizes a failed capture and binds it to ``register``.

    This pins the contract that all step-failure modes (timeout,
    render error, SSH disconnect, *guardrail block*) are
    indistinguishable to downstream ``when:`` clauses — they all see
    ``.failed == True`` and a non-None ``failure_reason``. A rescue
    step branching on ``result.failed`` should fire.
    """
    playbook = load_playbook_from_str(
        """
name: block-register
steps:
  - name: try-reload
    command: reload
    register: result
    on_failure: continue
  - name: rescue
    command: show running-config
    when: result.failed
"""
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={
            "show running-config": StreamScript(
                chunks=(stdout_chunk("conf\n"),)
            )
        },
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()
    policy = _policy(_block_reload())

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
        guardrail_policy=policy,
    )

    # The rescue step ran because `result.failed` evaluated True after
    # the block bound the synthesized failed capture.
    assert r1.calls == ["show running-config"]

    outcome = _outcome_for(result, "r1")
    assert outcome.success is True  # on_failure=continue keeps us going
    assert outcome.steps_failed == 1  # try-reload was blocked
    assert outcome.steps_run == 1  # rescue ran


# ===========================================================================
# 10. Dry-run still enforces guardrails (the operator's safety preview)
# ===========================================================================


async def test_dry_run_still_enforces_guardrails(
    simple_inventory: Inventory,
) -> None:
    """Dry-run is the operator's safety preview — guardrails fire there too.

    A "would this be refused?" answer is the entire point of running
    ``--dry-run`` against a guardrail-protected playbook. If guardrails
    only fired on real runs, the operator would discover the block at
    2am during a maintenance window instead of in code review.
    """
    playbook = load_playbook_from_str(
        """
name: dry-run-block
steps:
  - name: dangerous
    command: reload
"""
    )

    r1 = FakeSSHClient("r1")
    pool = FakePool({"r1": r1})
    sink = RecordingSink()
    policy = _policy(_block_reload())

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(
            devices=(simple_inventory.devices[0],),
            dry_run=True,
        ),
        [sink],
        inventory=simple_inventory,
        guardrail_policy=policy,
    )

    # Dry-run never touches the pool, so the absence of pool acquires
    # also confirms the guardrail check fired *before* the (skipped)
    # SSH path — there's no other code that could prevent acquire().
    assert pool.acquires == []
    assert r1.calls == []

    outcome = _outcome_for(result, "r1")
    assert outcome.success is False
    assert outcome.failure_reason is not None
    assert "cisco-ios-reload" in outcome.failure_reason

    [ev] = _events_of(sink.events, GuardrailEvaluated)
    assert ev.outcome == "block"
    assert ev.command == "reload"


# ===========================================================================
# 11. Device-type scoping: a linux-only rule does not fire on cisco_ios
# ===========================================================================


async def test_rule_scoped_to_other_device_type_does_not_fire(
    simple_inventory: Inventory,
) -> None:
    """A ``linux``-only rule must not fire on ``cisco_ios`` devices.

    The registry's per-device-type bucketing is a hot path (every step,
    every device). This test pins the contract end-to-end: a rule whose
    ``device_types`` excludes the current device produces an ``allow``
    with no matches and zero suppression of the underlying command.
    """
    playbook = load_playbook_from_str(
        """
name: scoped
steps:
  - name: dangerous-on-linux
    command: rm -rf /
"""
    )

    # `simple_inventory` provides cisco_ios devices, so a linux-only
    # rule should be invisible to them. The `rm -rf /` command itself
    # is harmless when no rule matches and the FakeSSHClient short-
    # circuits it with scripted output.
    linux_rule = Guardrail(
        name="linux-rm-rootfs",
        description="Refuse rm -rf /",
        pattern=r"^rm\s+-rf\s+/",
        device_types=("linux",),
        severity=GuardrailSeverity.BLOCK,
    )

    r1 = FakeSSHClient(
        "r1",
        scripts={"rm -rf /": StreamScript(chunks=(stdout_chunk("done\n"),))},
    )
    pool = FakePool({"r1": r1})
    sink = RecordingSink()
    policy = _policy(linux_rule)

    result = await run_playbook(
        _as_pool(pool),
        playbook,
        PlaybookRunOptions(devices=(simple_inventory.devices[0],)),
        [sink],
        inventory=simple_inventory,
        guardrail_policy=policy,
    )

    assert result.succeeded is True
    assert r1.calls == ["rm -rf /"]

    [ev] = _events_of(sink.events, GuardrailEvaluated)
    assert ev.outcome == "allow"
    assert ev.matches == ()
    assert ev.bypassed == ()
