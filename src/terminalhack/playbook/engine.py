"""Playbook execution engine.

The engine takes a validated :class:`PlaybookModel` plus a set of selected
devices and runs the steps against each device in parallel. It reuses the
existing :class:`~terminalhack.ssh.pool.ConnectionPool` for transport and the
existing :class:`~terminalhack.exec.events` event types so all sinks (TUI,
log writer, SQLite index) work transparently with playbook runs.

Design choices
--------------

* **Per-device sequential, cross-device parallel.** Each device executes its
  steps in declaration order on a single SSH session. Up to
  ``max_concurrency`` devices run at once. This matches what real network
  operators expect and avoids the "two parallel CLIs on one Cisco device"
  failure mode.
* **One ``DeviceContext`` per device.** Captures registered by ``register:``
  are scoped to the device that produced them; a step on device A never
  sees variables from device B. This makes templating predictable and
  isolates failures.
* **Failures are isolated by default.** A step abort on one device does not
  cancel the rest of the cluster; ``stop_on_device_failure`` is opt-in for
  callers that want fail-fast batch semantics.
* **Handlers run after main steps.** Notified handlers fire once per device
  in declaration order, but only if the device did not abort (an aborting
  failure leaves state too uncertain for handlers to be safe).
* **Dry-run never opens an SSH connection.** It still renders templates and
  evaluates ``when`` clauses so the user catches typos and undefined
  variables locally, but it never touches the network. Captured outputs
  are synthesised as empty strings (see
  :func:`~terminalhack.playbook.context.make_synthetic_capture`), which
  forces ``when:`` checks to be conservative for downstream steps.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from jinja2 import TemplateError
from jinja2.sandbox import SandboxedEnvironment

from terminalhack.errors import PlaybookError, TerminalhackError
from terminalhack.exec.events import (
    CommandEnd,
    CommandStart,
    DeviceConnected,
    DeviceEnd,
    DeviceFailed,
    DeviceStart,
    GuardrailEvaluated,
    GuardrailMatchInfo,
    OutputChunkEvent,
    SessionEnd,
    SessionStart,
    StepSkipped,
)
from terminalhack.exec.sinks import EventBroker, EventSink
from terminalhack.guardrails.models import GuardrailOutcome
from terminalhack.guardrails.policy import GuardrailPolicy
from terminalhack.inventory.models import Device, Inventory
from terminalhack.ssh.client import OutputChunk
from terminalhack.ssh.pool import ConnectionPool
from terminalhack.utils.logging import get_logger

from .context import CapturedOutput, DeviceContext, build_initial_context
from .jinja import make_environment, render_string
from .models import HandlerModel, PlaybookModel, StepModel

_log = get_logger(__name__)


# ---------------------------------------------------------------------------
# Public dataclasses
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class PlaybookRunOptions:
    """Caller-supplied knobs for a single playbook execution.

    The plan/options split mirrors :class:`~terminalhack.exec.engine.ExecutionPlan`
    versus the engine's constructor: things that describe *what* to run
    live here, things that describe *how* (transport, sinks) live on the
    engine itself.
    """

    devices: tuple[Device, ...]
    """Devices selected for this run, in user-specified order."""

    extra_vars: dict[str, Any] = field(default_factory=dict)
    """CLI ``--var key=value`` overrides applied last (highest precedence)."""

    tags: tuple[str, ...] = ()
    """If non-empty, only steps with at least one matching tag run.

    The special tag ``always`` is honoured - tagged steps still run even
    when ``--tags`` would otherwise exclude them. ``--skip-tags`` can
    still exclude an ``always`` step if the user explicitly lists it.
    """

    skip_tags: tuple[str, ...] = ()
    """Steps with any matching tag are skipped. Wins over :attr:`tags`."""

    dry_run: bool = False
    """Render templates and evaluate ``when`` clauses without touching SSH."""

    max_concurrency: int = 16
    """Maximum number of devices running in parallel."""

    label: str = ""
    """Session label override; defaults to ``playbook.name`` when empty."""

    stop_on_device_failure: bool = False
    """If True, the first aborting device cancels the remaining devices."""

    def __post_init__(self) -> None:
        if not self.devices:
            raise TerminalhackError("playbook run has no devices")
        if self.max_concurrency <= 0:
            raise TerminalhackError("max_concurrency must be > 0")


@dataclass(slots=True)
class DeviceOutcome:
    """Per-device summary returned after a playbook run."""

    device: str
    success: bool
    steps_run: int = 0
    steps_skipped: int = 0
    steps_failed: int = 0
    handlers_run: int = 0
    failure_reason: str | None = None


@dataclass(slots=True)
class PlaybookRunResult:
    """Aggregate outcome of one playbook execution."""

    session_id: str
    success_devices: tuple[str, ...]
    failed_devices: tuple[str, ...]
    outcomes: tuple[DeviceOutcome, ...]
    duration_seconds: float

    @property
    def succeeded(self) -> bool:
        return not self.failed_devices

    @property
    def total_steps_skipped(self) -> int:
        return sum(o.steps_skipped for o in self.outcomes)

    @property
    def total_handler_runs(self) -> int:
        return sum(o.handlers_run for o in self.outcomes)


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class PlaybookEngine:
    """Run a :class:`PlaybookModel` against a set of devices.

    The engine is intentionally slim: it owns the broker wiring and the
    per-device coroutine plumbing, and delegates everything else to:

    * :mod:`terminalhack.playbook.jinja` for template rendering
    * :mod:`terminalhack.playbook.context` for per-device variable scope
    * :mod:`terminalhack.ssh.pool` for connection management

    This composition makes each piece independently testable and keeps the
    engine itself free of network or filesystem dependencies.
    """

    def __init__(
        self,
        pool: ConnectionPool,
        broker: EventBroker,
        inventory: Inventory,
        *,
        env: SandboxedEnvironment | None = None,
        guardrail_policy: GuardrailPolicy | None = None,
    ) -> None:
        self._pool = pool
        self._broker = broker
        self._inventory = inventory
        # The Jinja environment is stateless; share one across all devices
        # to avoid the per-device set-up cost.
        self._env = env or make_environment()
        # Optional dangerous-command policy. When ``None`` the engine skips
        # the consult call entirely so guardrail-disabled runs pay zero
        # overhead (no event allocation, no frozenset math, no callback
        # plumbing). When set, every rendered command is screened just
        # before execution.
        self._guardrail_policy = guardrail_policy

    async def run(
        self,
        playbook: PlaybookModel,
        options: PlaybookRunOptions,
    ) -> PlaybookRunResult:
        session_id = uuid.uuid4().hex
        await self._broker.start()

        # Compose the SessionStart so log writers and SQLite index can show
        # something meaningful for "what was attempted on this device". For
        # playbooks we use the step labels (not raw commands) because they
        # are stable and unrendered commands would be confusing.
        step_labels = tuple(s.step_label() for s in playbook.steps)
        await self._broker.publish(
            SessionStart(
                session_id=session_id,
                label=options.label or playbook.name or "playbook",
                devices=tuple(d.name for d in options.devices),
                commands=step_labels,
            )
        )

        cancel_event = asyncio.Event()
        outcomes: list[DeviceOutcome] = []
        device_semaphore = asyncio.Semaphore(options.max_concurrency)

        start = time.monotonic()
        try:
            tasks = [
                asyncio.create_task(
                    self._run_device(
                        session_id=session_id,
                        device=device,
                        playbook=playbook,
                        options=options,
                        cancel_event=cancel_event,
                        device_semaphore=device_semaphore,
                    ),
                    name=f"playbook:{device.name}",
                )
                for device in options.devices
            ]
            for coro in asyncio.as_completed(tasks):
                outcome = await coro
                outcomes.append(outcome)
                if not outcome.success and options.stop_on_device_failure:
                    cancel_event.set()
        finally:
            duration = time.monotonic() - start
            success_devices = tuple(o.device for o in outcomes if o.success)
            failed_devices = tuple(o.device for o in outcomes if not o.success)
            await self._broker.publish(
                SessionEnd(
                    session_id=session_id,
                    success_count=len(success_devices),
                    failed_count=len(failed_devices),
                    duration_seconds=duration,
                )
            )
            await self._broker.aclose()

        # Sort outcomes back into the user-supplied device order so the
        # CLI/TUI summary lines line up with the inventory listing.
        order = {d.name: i for i, d in enumerate(options.devices)}
        outcomes.sort(key=lambda o: order.get(o.device, len(order)))

        return PlaybookRunResult(
            session_id=session_id,
            success_devices=tuple(o.device for o in outcomes if o.success),
            failed_devices=tuple(o.device for o in outcomes if not o.success),
            outcomes=tuple(outcomes),
            duration_seconds=duration,
        )

    # ------------------------------------------------------------------
    # Per-device orchestration
    # ------------------------------------------------------------------

    async def _run_device(
        self,
        *,
        session_id: str,
        device: Device,
        playbook: PlaybookModel,
        options: PlaybookRunOptions,
        cancel_event: asyncio.Event,
        device_semaphore: asyncio.Semaphore,
    ) -> DeviceOutcome:
        await self._broker.publish(
            DeviceStart(session_id=session_id, device=device.name)
        )

        outcome = DeviceOutcome(device=device.name, success=True)
        # Per-device state outside the try/except so the finally block
        # can still report a sensible DeviceEnd if anything explodes.
        notified: list[str] = []

        try:
            # ---- Build the per-device context -------------------------------
            context = self._build_device_context(device, playbook, options)

            # ---- Filter steps by --tags / --skip-tags -----------------------
            selected_steps = list(self._filter_steps_by_tags(playbook.steps, options))

            if options.dry_run:
                # No SSH session needed for dry-run. Walk the steps with a
                # ``None`` client; the executor synthesises output.
                aborted_reason = await self._execute_steps(
                    session_id=session_id,
                    device=device,
                    steps=selected_steps,
                    total_steps=len(selected_steps),
                    context=context,
                    options=options,
                    client=None,
                    notified=notified,
                    outcome=outcome,
                    cancel_event=cancel_event,
                )
            else:
                async with device_semaphore:
                    if cancel_event.is_set():
                        raise TerminalhackError("cancelled before connect")
                    async with self._pool.acquire(device) as client:
                        await self._broker.publish(
                            DeviceConnected(
                                session_id=session_id, device=device.name
                            )
                        )
                        aborted_reason = await self._execute_steps(
                            session_id=session_id,
                            device=device,
                            steps=selected_steps,
                            total_steps=len(selected_steps),
                            context=context,
                            options=options,
                            client=client,
                            notified=notified,
                            outcome=outcome,
                            cancel_event=cancel_event,
                        )

                        # Run notified handlers only when the device did
                        # not abort. Aborts mean the remaining state is
                        # unsafe and handlers (which often "commit" or
                        # "save config") would be a risky thing to fire.
                        if aborted_reason is None and notified:
                            await self._run_handlers(
                                session_id=session_id,
                                device=device,
                                playbook=playbook,
                                notified=notified,
                                context=context,
                                client=client,
                                outcome=outcome,
                            )

            if aborted_reason is not None:
                outcome.success = False
                outcome.failure_reason = aborted_reason

        except asyncio.CancelledError:
            outcome.success = False
            outcome.failure_reason = "cancelled"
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
            outcome.success = False
            outcome.failure_reason = f"{type(exc).__name__}: {exc}"
            await self._broker.publish(
                DeviceFailed(
                    session_id=session_id,
                    device=device.name,
                    error=str(exc),
                    error_type=type(exc).__name__,
                )
            )
            _log.warning(
                "playbook_device_failed",
                device=device.name,
                error=str(exc),
                error_type=type(exc).__name__,
            )
        finally:
            await self._broker.publish(
                DeviceEnd(
                    session_id=session_id,
                    device=device.name,
                    success=outcome.success,
                )
            )
        return outcome

    # ------------------------------------------------------------------
    # Context construction
    # ------------------------------------------------------------------

    def _build_device_context(
        self,
        device: Device,
        playbook: PlaybookModel,
        options: PlaybookRunOptions,
    ) -> DeviceContext:
        """Assemble a :class:`DeviceContext` with all variables resolved.

        The playbook ``vars:`` block can itself contain Jinja templates
        (e.g. ``audit_id: "{{ device.name }}-1234"``). We render those
        eagerly *before* the first step runs so the values are stable
        across all steps and ``when`` clauses on this device.
        """
        # Render playbook vars against a "minimal" context (device + group
        # + device.vars + extra_vars). Playbook vars cannot reference each
        # other - if users need composition they can layer extra steps.
        groups_by_name: dict[str, dict[str, Any]] = {
            g.name: dict(g.vars) for g in self._inventory.groups
        }
        device_groups = [
            g.name
            for g in self._inventory.groups
            if any(d.name == device.name for d in g.devices)
        ]

        prelim_vars: dict[str, Any] = {}
        for gname in device_groups:
            prelim_vars.update(groups_by_name[gname])
        prelim_vars.update(device.vars)
        if options.extra_vars:
            prelim_vars.update(options.extra_vars)

        prelim_ctx: dict[str, Any] = {
            "device": device,
            "vars": prelim_vars,
            "groups": groups_by_name,
            "playbook": {
                "name": playbook.name,
                "description": playbook.description,
                "tags": list(playbook.tags),
            },
        }

        rendered_pb_vars: dict[str, Any] = {}
        for k, v in playbook.vars.items():
            if isinstance(v, str):
                rendered_pb_vars[k] = render_string(
                    self._env,
                    v,
                    prelim_ctx,
                    where=f"playbook var {k!r}",
                )
            else:
                # Non-string values (numbers, lists, dicts) pass through
                # untouched. Recursive template rendering would be a
                # foot-gun without a clear use case.
                rendered_pb_vars[k] = v

        return build_initial_context(
            device=device,
            inventory=self._inventory,
            playbook_vars=rendered_pb_vars,
            playbook_meta={
                "name": playbook.name,
                "description": playbook.description,
                "tags": list(playbook.tags),
            },
            extra_vars=options.extra_vars,
        )

    # ------------------------------------------------------------------
    # Tag filtering
    # ------------------------------------------------------------------

    @staticmethod
    def _filter_steps_by_tags(
        steps: Sequence[StepModel],
        options: PlaybookRunOptions,
    ) -> Iterable[StepModel]:
        """Yield steps that survive ``--tags`` / ``--skip-tags`` filtering.

        Semantics intentionally mirror Ansible:

        * If ``options.tags`` is empty, every step is candidate-included.
        * Otherwise a step is candidate-included iff it has at least one
          tag in ``options.tags`` OR carries the special ``always`` tag.
        * ``options.skip_tags`` then removes any step with a matching tag,
          *including* ``always`` steps if ``always`` is in ``skip_tags``
          (this matches Ansible's explicit-override behaviour).
        """
        wanted = set(options.tags)
        skip = set(options.skip_tags)

        for step in steps:
            step_tags = set(step.tags)
            if wanted:
                included = bool(step_tags & wanted) or "always" in step_tags
                if not included:
                    continue
            if step_tags & skip:
                continue
            yield step

    # ------------------------------------------------------------------
    # Step execution
    # ------------------------------------------------------------------

    async def _execute_steps(
        self,
        *,
        session_id: str,
        device: Device,
        steps: Sequence[StepModel],
        total_steps: int,
        context: DeviceContext,
        options: PlaybookRunOptions,
        client: Any,  # SSHClient or None for dry-run
        notified: list[str],
        outcome: DeviceOutcome,
        cancel_event: asyncio.Event,
    ) -> str | None:
        """Run the filtered step list. Returns the abort reason or ``None``."""
        for index, step in enumerate(steps):
            if cancel_event.is_set():
                # Treat global cancellation as a soft abort - no further
                # steps run, but we don't mark the device as failed for a
                # cooperative cancel (caller already knows).
                await self._publish_skip(
                    session_id, device, step, index, total_steps, "cancelled"
                )
                outcome.steps_skipped += 1
                return "cancelled"

            # ---- Render command + when ------------------------------------
            try:
                rendered_command = self._render_command(step, context)
            except PlaybookError as exc:
                outcome.steps_failed += 1
                if step.on_failure == "abort":
                    return f"render error in {step.step_label()!r}: {exc}"
                # continue: log a skip-style event so the user sees the
                # template error in the live stream.
                await self._publish_skip(
                    session_id,
                    device,
                    step,
                    index,
                    total_steps,
                    f"render error: {exc}",
                )
                continue

            try:
                if step.when is not None and not self._evaluate_when(
                    step.when, context
                ):
                    await self._publish_skip(
                        session_id,
                        device,
                        step,
                        index,
                        total_steps,
                        "when=false",
                    )
                    outcome.steps_skipped += 1
                    continue
            except PlaybookError as exc:
                outcome.steps_failed += 1
                if step.on_failure == "abort":
                    return f"when error in {step.step_label()!r}: {exc}"
                await self._publish_skip(
                    session_id,
                    device,
                    step,
                    index,
                    total_steps,
                    f"when error: {exc}",
                )
                continue

            # ---- Guardrail policy check -----------------------------------
            # Screen the *rendered* command (not the template) so a guardrail
            # can match the actual byte stream that would hit the device.
            # Runs even in dry-run: the whole point of guardrails is to give
            # the operator a "this would be refused" answer before they touch
            # production. Skipped entirely when no policy is wired so
            # guardrail-disabled runs pay zero overhead.
            if self._guardrail_policy is not None:
                # See _guardrail_check docstring: None = allowed,
                # "" = blocked-but-continue, non-empty = blocked-and-abort.
                block_action = await self._guardrail_check(
                    session_id=session_id,
                    device=device,
                    step=step,
                    rendered_command=rendered_command,
                    context=context,
                    outcome=outcome,
                )
                if block_action is not None:
                    if block_action:  # non-empty abort reason
                        return block_action
                    continue  # blocked, but on_failure=continue

            # ---- Execute the command --------------------------------------
            capture = await self._run_step(
                session_id=session_id,
                device=device,
                step=step,
                step_index=index,
                total_steps=total_steps,
                rendered_command=rendered_command,
                client=client,
                dry_run=options.dry_run,
            )

            # Always bind the capture if requested, even on failure, so
            # later ``when:`` clauses can branch on ``foo.failed``.
            if step.register_as is not None:
                context.bind(step.register_as, capture)

            if capture.success:
                outcome.steps_run += 1
                # Queue handler notifications only on success.
                for handler_name in step.notify:
                    if handler_name not in notified:
                        notified.append(handler_name)
            else:
                outcome.steps_failed += 1
                if step.on_failure == "abort":
                    return (
                        f"step {step.step_label()!r} failed: "
                        f"{capture.failure_reason or 'unknown error'}"
                    )

        return None

    async def _guardrail_check(
        self,
        *,
        session_id: str,
        device: Device,
        step: StepModel,
        rendered_command: str,
        context: DeviceContext,
        outcome: DeviceOutcome,
    ) -> str | None:
        """Consult the guardrail policy and emit a :class:`GuardrailEvaluated`.

        Returns
        -------
        ``None``
            The command was allowed (no rules matched, only ``WARN`` rules
            matched, or a ``CONFIRM`` callback approved it). Caller should
            proceed to ``_run_step``.
        ``""`` (empty string)
            The command was blocked but ``on_failure: continue`` was set.
            Caller should ``continue`` to the next step.
        Non-empty ``str``
            The command was blocked and ``on_failure: abort`` was set. The
            string is the abort reason that the caller should return up the
            stack to terminate this device's run.

        The split between empty-string ("continue") and non-empty
        ("abort") return values lets the caller distinguish the two
        outcomes without needing a tuple — the empty-string sentinel is
        unambiguous because a real abort reason always includes the step
        label and is therefore non-empty.

        On a block, the helper also synthesizes a failed
        :class:`CapturedOutput` and binds it to ``step.register_as`` (when
        set) so downstream ``when:`` clauses can branch on
        ``foo.failed``. ``outcome.steps_failed`` is incremented exactly
        once per blocked step. Notify handlers are *not* queued because
        ``capture.success`` is ``False``.
        """
        # Caller already checked self._guardrail_policy is not None, but
        # assert it here for type checkers and to catch any future caller
        # that forgets the guard.
        assert self._guardrail_policy is not None

        decision = await self._guardrail_policy.consult(
            command=rendered_command,
            device=device.name,
            device_type=device.device_type,
            extra_bypass=step.bypass_guardrails,
        )

        # Always emit GuardrailEvaluated, even on ALLOW with zero matches.
        # This gives auditors an unambiguous "we evaluated and the answer
        # was 'no rule fires'" signal — distinguishable from "we forgot
        # to evaluate". Sinks that don't care can filter on
        # ``outcome != "allow" or matches``.
        is_block = decision.outcome == GuardrailOutcome.BLOCK
        await self._broker.publish(
            GuardrailEvaluated(
                session_id=session_id,
                device=device.name,
                command=rendered_command,
                outcome="block" if is_block else "allow",
                reason=decision.reason,
                matches=tuple(
                    GuardrailMatchInfo(
                        rule_name=m.guardrail.name,
                        severity=m.guardrail.severity.value,
                        span=m.span,
                    )
                    for m in decision.matches
                ),
                bypassed=tuple(decision.bypassed),
                step_name=step.step_label(),
            )
        )

        if not is_block:
            return None

        # ---- Block: synthesize a failed capture and bind it ----------
        # The command never touched the network, so command_start /
        # command_end are deliberately not emitted. The
        # GuardrailEvaluated event above is the audit record. We still
        # build a CapturedOutput so register_as bindings remain
        # consistent with every other failure mode (timeout, render
        # error, SSH disconnect): downstream steps can do
        #   when: not reload_result.success
        # and the bound capture's failure_reason explains why.
        capture = CapturedOutput(
            command=rendered_command,
            step=step.step_label(),
        )
        capture.mark_failed(decision.reason)
        if step.register_as is not None:
            context.bind(step.register_as, capture)
        outcome.steps_failed += 1

        if step.on_failure == "abort":
            return (
                f"step {step.step_label()!r} blocked by guardrail: "
                f"{decision.reason}"
            )
        # on_failure == "continue" — sentinel empty string means "proceed
        # to next step without aborting". Distinguishable from the abort
        # reason because the abort reason always includes the step label
        # and is therefore non-empty.
        return ""

    async def _run_step(
        self,
        *,
        session_id: str,
        device: Device,
        step: StepModel,
        step_index: int,
        total_steps: int,
        rendered_command: str,
        client: Any,
        dry_run: bool,
    ) -> CapturedOutput:
        """Run a single rendered step and return the captured output.

        Always emits a matching CommandStart/CommandEnd pair, even on
        failure or in dry-run, so consumers see a consistent event stream.
        """
        step_label = step.step_label()
        await self._broker.publish(
            CommandStart(
                session_id=session_id,
                device=device.name,
                command=rendered_command,
                index=step_index,
                step_name=step_label,
                total_steps=total_steps,
            )
        )

        capture = CapturedOutput(command=rendered_command, step=step_label)
        start = time.monotonic()
        error: str | None = None

        try:
            if dry_run:
                # Synthetic chunk so the user sees something in the live
                # stream and the log file. Mark it as stdout for renderers
                # that style stderr differently.
                synthetic_text = f"[dry-run] would execute: {rendered_command}\n"
                await self._broker.publish(
                    OutputChunkEvent(
                        session_id=session_id,
                        device=device.name,
                        command=rendered_command,
                        chunk=OutputChunk(
                            stream="stdout",
                            text=synthetic_text,
                            monotonic_ts=time.monotonic(),
                        ),
                    )
                )
                # Capture stays empty (per make_synthetic_capture's
                # contract) so downstream when:'s are conservative.
                capture.success = True
            else:
                # Per-step timeout overrides the engine-wide command
                # timeout via asyncio.timeout() if set. Otherwise we let
                # the SSH client's own timeout fire.
                if step.timeout is not None:
                    async with asyncio.timeout(step.timeout):
                        await self._stream_into(client, rendered_command, capture,
                                                session_id, device.name)
                else:
                    await self._stream_into(client, rendered_command, capture,
                                            session_id, device.name)
        except asyncio.CancelledError:
            error = "cancelled"
            capture.mark_failed(error)
            raise
        except TimeoutError as exc:
            error = f"step timeout after {step.timeout}s"
            capture.mark_failed(error)
            _log.warning(
                "playbook_step_timeout",
                device=device.name,
                step=step_label,
                timeout=step.timeout,
                error=str(exc),
            )
        except BaseException as exc:
            error = f"{type(exc).__name__}: {exc}"
            capture.mark_failed(error)
            _log.warning(
                "playbook_step_failed",
                device=device.name,
                step=step_label,
                error=str(exc),
                error_type=type(exc).__name__,
            )
        finally:
            capture.duration_seconds = time.monotonic() - start
            await self._broker.publish(
                CommandEnd(
                    session_id=session_id,
                    device=device.name,
                    command=rendered_command,
                    duration_seconds=capture.duration_seconds,
                    error=error,
                    step_name=step_label,
                )
            )

        return capture

    async def _stream_into(
        self,
        client: Any,
        rendered_command: str,
        capture: CapturedOutput,
        session_id: str,
        device_name: str,
    ) -> None:
        """Pump ``client.stream`` into ``capture`` and broadcast each chunk."""
        async for chunk in client.stream(rendered_command):
            await self._broker.publish(
                OutputChunkEvent(
                    session_id=session_id,
                    device=device_name,
                    command=rendered_command,
                    chunk=chunk,
                )
            )
            if chunk.stream == "stdout":
                capture.append_stdout(chunk.text)
            else:
                capture.append_stderr(chunk.text)

    # ------------------------------------------------------------------
    # Handler execution
    # ------------------------------------------------------------------

    async def _run_handlers(
        self,
        *,
        session_id: str,
        device: Device,
        playbook: PlaybookModel,
        notified: list[str],
        context: DeviceContext,
        client: Any,
        outcome: DeviceOutcome,
    ) -> None:
        """Run notified handlers in declaration order.

        Handlers are deduplicated by ``notified`` already (the step
        executor only appends a name once). They run after main steps and
        do not affect device success: a handler failure is logged but
        does not flip ``outcome.success`` to False, matching the "main
        steps describe intent, handlers describe side-effects" model.
        """
        notified_set = set(notified)
        # Iterate in *declaration* order so the playbook author controls
        # the firing order regardless of which step did the notifying.
        for handler in playbook.handlers:
            if handler.name not in notified_set:
                continue
            await self._run_one_handler(
                session_id=session_id,
                device=device,
                handler=handler,
                context=context,
                client=client,
            )
            outcome.handlers_run += 1

    async def _run_one_handler(
        self,
        *,
        session_id: str,
        device: Device,
        handler: HandlerModel,
        context: DeviceContext,
        client: Any,
    ) -> None:
        # Use a "handler:NAME" prefix on step_name so renderers can
        # visually distinguish handler output from main-step output.
        label = f"handler:{handler.name}"
        try:
            rendered = render_string(
                self._env,
                handler.command,
                context.as_jinja_dict(),
                where=f"handler {handler.name!r}",
            )
        except PlaybookError as exc:
            # Render error: emit a synthetic command pair carrying the
            # error so consumers see *something* attributed to this
            # handler. Don't raise - handlers are best-effort.
            await self._broker.publish(
                CommandStart(
                    session_id=session_id,
                    device=device.name,
                    command=handler.command,
                    index=0,
                    step_name=label,
                    total_steps=0,
                )
            )
            await self._broker.publish(
                CommandEnd(
                    session_id=session_id,
                    device=device.name,
                    command=handler.command,
                    duration_seconds=0.0,
                    error=f"render error: {exc}",
                    step_name=label,
                )
            )
            return

        await self._broker.publish(
            CommandStart(
                session_id=session_id,
                device=device.name,
                command=rendered,
                index=0,
                step_name=label,
                total_steps=0,
            )
        )

        capture = CapturedOutput(command=rendered, step=label)
        start = time.monotonic()
        error: str | None = None
        try:
            if handler.timeout is not None:
                async with asyncio.timeout(handler.timeout):
                    await self._stream_into(
                        client, rendered, capture, session_id, device.name
                    )
            else:
                await self._stream_into(
                    client, rendered, capture, session_id, device.name
                )
        except asyncio.CancelledError:
            error = "cancelled"
            raise
        except TimeoutError:
            error = f"handler timeout after {handler.timeout}s"
        except BaseException as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            await self._broker.publish(
                CommandEnd(
                    session_id=session_id,
                    device=device.name,
                    command=rendered,
                    duration_seconds=time.monotonic() - start,
                    error=error,
                    step_name=label,
                )
            )

    # ------------------------------------------------------------------
    # Template helpers
    # ------------------------------------------------------------------

    def _render_command(self, step: StepModel, context: DeviceContext) -> str:
        """Render ``step.command`` against the device's current context."""
        rendered = render_string(
            self._env,
            step.command,
            context.as_jinja_dict(),
            where=f"step {step.step_label()!r} command",
        )
        # An empty rendered command is almost certainly a mistake (e.g.
        # ``{% if x %}foo{% endif %}`` with x=False); turn it into a
        # crisp error rather than letting SSH reject ``""``.
        if not rendered.strip():
            raise PlaybookError(
                f"step {step.step_label()!r} rendered to an empty command"
            )
        return rendered

    def _evaluate_when(self, expr: str, context: DeviceContext) -> bool:
        """Evaluate a ``when:`` Jinja expression as a Python boolean.

        We use :meth:`SandboxedEnvironment.compile_expression` rather than
        rendering ``"{{ EXPR }}"`` because compiling treats ``EXPR`` as a
        Python-like expression (``foo.failed and uptime.lines | length > 0``)
        without requiring the user to wrap it in ``{{ }}``.
        """
        try:
            evaluator = self._env.compile_expression(expr)
        except TemplateError as exc:
            raise PlaybookError(f"invalid when expression {expr!r}: {exc}") from exc
        try:
            value = evaluator(**context.as_jinja_dict())
        except TemplateError as exc:
            raise PlaybookError(f"failed to evaluate when {expr!r}: {exc}") from exc
        except Exception as exc:
            # Sandbox errors and runtime errors land here. Wrap them so
            # the user gets a uniform PlaybookError surface.
            raise PlaybookError(
                f"failed to evaluate when {expr!r}: {type(exc).__name__}: {exc}"
            ) from exc
        return bool(value)

    # ------------------------------------------------------------------
    # Skip / event helpers
    # ------------------------------------------------------------------

    async def _publish_skip(
        self,
        session_id: str,
        device: Device,
        step: StepModel,
        index: int,
        total_steps: int,
        reason: str,
    ) -> None:
        """Publish a :class:`StepSkipped` event in order.

        Awaited inline (rather than fire-and-forget) so the skip event
        cannot be reordered behind the next step's ``CommandStart`` if
        the broker queue is under back-pressure.
        """
        await self._broker.publish(
            StepSkipped(
                session_id=session_id,
                device=device.name,
                step_name=step.step_label(),
                step_index=index,
                total_steps=total_steps,
                reason=reason,
            )
        )


# ---------------------------------------------------------------------------
# Convenience wiring
# ---------------------------------------------------------------------------


async def run_playbook(
    pool: ConnectionPool,
    playbook: PlaybookModel,
    options: PlaybookRunOptions,
    sinks: Iterable[EventSink],
    *,
    inventory: Inventory,
    env: SandboxedEnvironment | None = None,
    guardrail_policy: GuardrailPolicy | None = None,
) -> PlaybookRunResult:
    """High-level helper that wires up a broker, the engine, and the sinks.

    Most callers (CLI, TUI, tests) want this rather than the lower-level
    engine + broker dance. The semantics mirror
    :func:`terminalhack.exec.engine.run_plan` so the two execution paths
    feel identical at the call site.

    Pass ``guardrail_policy`` to enable dangerous-command screening: every
    rendered command is consulted against the policy before execution and
    blocked commands abort or skip the step per ``on_failure`` semantics.
    Defaults to ``None`` (no screening) so existing call sites keep their
    behaviour unchanged.
    """
    broker = EventBroker()
    for sink in sinks:
        broker.add_sink(sink)
    engine = PlaybookEngine(
        pool,
        broker,
        inventory,
        env=env,
        guardrail_policy=guardrail_policy,
    )
    return await engine.run(playbook, options)


__all__ = [
    "DeviceOutcome",
    "PlaybookEngine",
    "PlaybookRunOptions",
    "PlaybookRunResult",
    "run_playbook",
]
