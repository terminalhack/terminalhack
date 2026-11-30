"""Execution engine: plans, events, sinks, and the orchestration loop."""

from __future__ import annotations

from terminalhack.exec.engine import (
    ExecutionEngine,
    ExecutionPlan,
    ExecutionResult,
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
    GuardrailEvaluated,
    GuardrailMatchInfo,
    OutputChunkEvent,
    SessionEnd,
    SessionStart,
    StepSkipped,
)
from terminalhack.exec.sinks import CallbackSink, EventBroker, EventSink

__all__ = [
    "CallbackSink",
    "CommandEnd",
    "CommandStart",
    "DeviceConnected",
    "DeviceEnd",
    "DeviceFailed",
    "DeviceStart",
    "EventBroker",
    "EventSink",
    "ExecutionEngine",
    "ExecutionEvent",
    "ExecutionPlan",
    "ExecutionResult",
    "GuardrailEvaluated",
    "GuardrailMatchInfo",
    "OutputChunkEvent",
    "SessionEnd",
    "SessionStart",
    "StepSkipped",
    "make_plan",
    "run_plan",
]
