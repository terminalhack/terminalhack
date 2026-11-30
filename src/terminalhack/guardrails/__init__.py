"""Dangerous-command guardrails.

The guardrails subsystem inspects every command the engine is about to run
against a registry of regex patterns scoped by device type. Each match
produces a :class:`GuardrailDecision` that the engine consults before opening
the SSH stream:

* ``allow`` — nothing matched, or every match was a soft warning.
* ``confirm`` — at least one matching guardrail requires explicit consent;
  the engine consults a caller-supplied callback (CLI prompt, TUI dialog,
  programmatic auto-yes).
* ``block`` — at least one matching guardrail is hard-blocking; only an
  explicit per-pattern bypass list can let the command through.

The guardrails module itself does no I/O beyond loading optional YAML
extension files. Prompting, TTY detection, and bypass-list management are
the caller's responsibility, which keeps the decision logic deterministic
and trivially unit-testable.

Public API
----------
- :class:`Guardrail` — a single named pattern + severity rule.
- :class:`GuardrailMatch` — what a command matched, with capture groups.
- :class:`GuardrailDecision` — allow/confirm/block plus the matches that
  drove that outcome and the human-readable summary.
- :class:`GuardrailRegistry` — the searchable collection of guardrails
  with built-in defaults and user-supplied additions.
- :class:`GuardrailPolicy` — the high-level façade the engine consumes:
  takes a command + device, returns a decision, optionally prompts.
- :func:`load_guardrails_from_path` / :func:`load_guardrails_from_str` —
  YAML loaders for user-defined guardrails.
"""

from __future__ import annotations

from terminalhack.guardrails.builtins import (
    BUILTIN_GUARDRAILS,
    builtin_registry,
)
from terminalhack.guardrails.loader import (
    load_guardrails_from_path,
    load_guardrails_from_str,
)
from terminalhack.guardrails.models import (
    Guardrail,
    GuardrailDecision,
    GuardrailMatch,
    GuardrailOutcome,
    GuardrailSeverity,
)
from terminalhack.guardrails.policy import (
    ConfirmCallback,
    GuardrailPolicy,
    GuardrailRegistry,
)

__all__ = [
    "BUILTIN_GUARDRAILS",
    "ConfirmCallback",
    "Guardrail",
    "GuardrailDecision",
    "GuardrailMatch",
    "GuardrailOutcome",
    "GuardrailPolicy",
    "GuardrailRegistry",
    "GuardrailSeverity",
    "builtin_registry",
    "load_guardrails_from_path",
    "load_guardrails_from_str",
]
