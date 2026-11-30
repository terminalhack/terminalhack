"""Event types emitted by the execution engine.

These events are the *only* contract between the engine and its consumers
(CLI renderer, TUI panes, log writer). New consumers can be added without
touching the engine, and the engine can be evolved without breaking the
existing renderers as long as the event surface stays compatible.

Every event carries enough context to be self-describing: device name,
session id, and a monotonically increasing sequence number so consumers can
correlate or replay them.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Literal

from terminalhack.ssh.client import OutputChunk

EventKind = Literal[
    "session_start",
    "session_end",
    "device_start",
    "device_connected",
    "device_failed",
    "command_start",
    "output_chunk",
    "command_end",
    "device_end",
    "step_skipped",
    "guardrail_evaluated",
]


@dataclass(slots=True, frozen=True)
class SessionStart:
    """Emitted once before any device work begins."""

    kind: Literal["session_start"] = field(default="session_start", init=False)
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    label: str = ""
    devices: tuple[str, ...] = ()
    commands: tuple[str, ...] = ()


@dataclass(slots=True, frozen=True)
class SessionEnd:
    kind: Literal["session_end"] = field(default="session_end", init=False)
    session_id: str = ""
    success_count: int = 0
    failed_count: int = 0
    duration_seconds: float = 0.0


@dataclass(slots=True, frozen=True)
class DeviceStart:
    kind: Literal["device_start"] = field(default="device_start", init=False)
    session_id: str = ""
    device: str = ""


@dataclass(slots=True, frozen=True)
class DeviceConnected:
    kind: Literal["device_connected"] = field(default="device_connected", init=False)
    session_id: str = ""
    device: str = ""


@dataclass(slots=True, frozen=True)
class DeviceFailed:
    kind: Literal["device_failed"] = field(default="device_failed", init=False)
    session_id: str = ""
    device: str = ""
    error: str = ""
    error_type: str = ""


@dataclass(slots=True, frozen=True)
class CommandStart:
    kind: Literal["command_start"] = field(default="command_start", init=False)
    session_id: str = ""
    device: str = ""
    command: str = ""
    index: int = 0  # position within the device's command list
    # Optional metadata populated by the playbook engine. The regular
    # ExecutionEngine leaves these empty for backward compatibility.
    step_name: str = ""
    total_steps: int = 0


@dataclass(slots=True, frozen=True)
class OutputChunkEvent:
    """Wraps :class:`OutputChunk` with addressing metadata for fan-out."""

    kind: Literal["output_chunk"] = field(default="output_chunk", init=False)
    session_id: str = ""
    device: str = ""
    command: str = ""
    chunk: OutputChunk | None = None


@dataclass(slots=True, frozen=True)
class CommandEnd:
    kind: Literal["command_end"] = field(default="command_end", init=False)
    session_id: str = ""
    device: str = ""
    command: str = ""
    duration_seconds: float = 0.0
    exit_status: int | None = None
    truncated: bool = False
    error: str | None = None
    step_name: str = ""


@dataclass(slots=True, frozen=True)
class StepSkipped:
    """A playbook step was skipped (when=false, tag filter, prior failure)."""

    kind: Literal["step_skipped"] = field(default="step_skipped", init=False)
    session_id: str = ""
    device: str = ""
    step_name: str = ""
    step_index: int = 0
    total_steps: int = 0
    reason: str = ""


@dataclass(slots=True, frozen=True)
class GuardrailMatchInfo:
    """Compact, JSON-friendly record of one guardrail match.

    Carries only the audit-relevant fields rather than the live
    :class:`~terminalhack.guardrails.models.GuardrailMatch` so the event
    stream stays decoupled from the guardrails package — sinks can
    serialize, log, or index events without importing
    ``terminalhack.guardrails``. Renderers that need the full rule
    description should re-resolve it from their own registry handle
    using :attr:`rule_name`.
    """

    rule_name: str
    severity: str  # "warn" / "confirm" / "block"
    span: tuple[int, int]


@dataclass(slots=True, frozen=True)
class GuardrailEvaluated:
    """A command was evaluated against the guardrail policy.

    Emitted exactly once per (device, command) pair, *before* the
    command actually runs. Recommended emission policy is "always emit"
    — including the ``allow`` / no-match case — so the audit trail can
    distinguish "we evaluated but nothing fired" from "we forgot to
    evaluate". Sinks that don't care about the no-match case can filter
    on ``outcome != "allow"`` or ``matches`` non-empty.

    The ``outcome`` field carries the *final* engine-facing verdict,
    after any confirm callback has been resolved:

    * ``"allow"``  — execution proceeds (nothing matched, only warns,
                     or a confirm callback returned True).
    * ``"block"``  — execution refused (a block rule fired, no callback
                     was configured for a confirm rule, or the operator
                     declined the prompt).

    A pre-callback ``"confirm"`` outcome is *not* emitted as a separate
    event; the engine resolves the prompt synchronously and emits one
    ``GuardrailEvaluated`` with the post-callback outcome (``"allow"``
    or ``"block"``). This keeps consumers from having to correlate
    matched-pre-prompt with resolved-post-prompt records.

    The string-typed ``outcome`` and per-match ``severity`` mirror the
    string values of :class:`~terminalhack.guardrails.models.GuardrailOutcome`
    and :class:`~terminalhack.guardrails.models.GuardrailSeverity`. Using
    plain strings keeps this module's import surface small and matches
    the JSON-friendly convention already established by ``kind``.
    """

    kind: Literal["guardrail_evaluated"] = field(
        default="guardrail_evaluated", init=False
    )
    session_id: str = ""
    device: str = ""
    command: str = ""
    outcome: str = ""  # "allow" / "block" — see class docstring
    reason: str = ""
    matches: tuple[GuardrailMatchInfo, ...] = ()
    bypassed: tuple[str, ...] = ()
    step_name: str = ""


@dataclass(slots=True, frozen=True)
class DeviceEnd:
    kind: Literal["device_end"] = field(default="device_end", init=False)
    session_id: str = ""
    device: str = ""
    success: bool = True


# Discriminated union for type-checked consumers.
ExecutionEvent = (
    SessionStart
    | SessionEnd
    | DeviceStart
    | DeviceConnected
    | DeviceFailed
    | CommandStart
    | OutputChunkEvent
    | CommandEnd
    | DeviceEnd
    | StepSkipped
    | GuardrailEvaluated
)
