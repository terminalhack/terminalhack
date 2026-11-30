"""Data models for the guardrail subsystem.

The models here are pure data — no I/O, no prompting, no engine integration.
They describe:

* what a guardrail rule looks like (:class:`Guardrail`),
* what happens when a single rule matches a command (:class:`GuardrailMatch`),
* what the engine should ultimately do (:class:`GuardrailDecision`).

Keeping the models I/O-free lets tests construct them directly and lets the
loader, registry, and policy layers stay narrowly scoped.

Pattern compilation
-------------------
Guardrails are authored as regex strings (so YAML files round-trip cleanly)
but compiled to :class:`re.Pattern` once at load time so per-command
evaluation is just a hash lookup + match call. The compiled pattern lives on
the model as a private attribute populated in ``model_post_init`` — Pydantic
doesn't know how to serialize ``re.Pattern`` and we don't want it to.

Severity model
--------------
We deliberately keep the severity ladder small and unambiguous:

* ``warn`` — log it, keep going. Useful for "audit but allow" rules.
* ``confirm`` — pause and ask the caller. Default for most production
  rules.
* ``block`` — refuse outright. The only way past a block is an explicit
  per-pattern bypass listed at policy construction time.

There is intentionally no "confirm-typed" tier yet — the bypass list at the
policy layer already provides a high-friction escape hatch, and adding a
third confirmation level would complicate every consumer (CLI, TUI, tests)
without a clear benefit. We can add it later if production usage demands it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator


class GuardrailSeverity(StrEnum):
    """How strictly a guardrail enforces itself.

    Inherits from :class:`enum.StrEnum` so YAML files can use bare
    strings (``severity: confirm``) and the values round-trip through
    Pydantic's JSON-compatible serializers without custom encoders.
    """

    WARN = "warn"
    CONFIRM = "confirm"
    BLOCK = "block"


class GuardrailOutcome(StrEnum):
    """The engine-facing verdict produced by evaluating a command.

    Distinct from :class:`GuardrailSeverity` because a single command can
    match multiple guardrails of differing severities; the *outcome* is the
    aggregated decision, not the severity of any one rule.
    """

    ALLOW = "allow"
    CONFIRM = "confirm"
    BLOCK = "block"


# Sentinel meaning "applies to every device type". Kept as a constant rather
# than a magic literal so refactors are grep-friendly and so type checkers
# can spot accidental misspellings.
DEVICE_TYPE_WILDCARD = "*"


class Guardrail(BaseModel):
    """A single named, severity-tagged regex rule.

    Attributes
    ----------
    name
        Stable identifier used in events, log messages, and the policy
        bypass list. Convention: lowercase, dash-separated, namespaced by
        device family (e.g. ``cisco-ios-reload``, ``linux-rm-rootfs``).
    description
        One-line human-readable summary surfaced in confirmation prompts.
        Should answer "what would running this break?" rather than
        restate the regex.
    pattern
        Regex applied to the *rendered* command (post-Jinja). Authored as
        a string for YAML round-tripping; compiled to :class:`re.Pattern`
        at construction time and exposed via :meth:`compiled_pattern`.

        Patterns are matched with :meth:`re.Pattern.search` (not
        ``fullmatch``), so anchors (``^`` / ``$``) are the author's
        responsibility. This matches operator intuition — most dangerous
        commands are recognized by a substring (``erase startup-config``)
        rather than a whole-string template.
    device_types
        Tuple of device-type names this guardrail applies to. The single
        entry ``("*",)`` means "every device type". An empty tuple is
        rejected at construction time because it would silently disable
        the rule.
    severity
        Decides whether a match is logged (``warn``), gates execution on
        a callback (``confirm``), or refuses outright (``block``).
    confirm_message
        Optional override for the confirmation prompt. ``{command}`` and
        ``{device}`` are interpolated. When unset, the prompt defaults to
        ``"{description} — proceed on {device}?"``.

    Notes
    -----
    The model is frozen (``frozen=True``) so guardrail instances can be
    safely cached, hashed, and shared across threads/tasks. The compiled
    pattern is stored on a private attribute that Pydantic ignores during
    serialization — ``model_dump()`` round-trips cleanly back to YAML.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(
        ...,
        description=(
            "Stable identifier (lowercase-dashes). Surfaced in events, "
            "logs, and the bypass list."
        ),
    )
    description: str = Field(
        ...,
        description="One-line summary of what the rule prevents.",
    )
    pattern: str = Field(
        ...,
        description="Regex applied to the rendered command via re.search().",
    )
    device_types: tuple[str, ...] = Field(
        default=(DEVICE_TYPE_WILDCARD,),
        description=(
            "Device types this rule applies to. ('*',) matches all. "
            "Empty tuple is rejected."
        ),
    )
    severity: GuardrailSeverity = Field(
        default=GuardrailSeverity.CONFIRM,
        description="warn / confirm / block.",
    )
    confirm_message: str | None = Field(
        default=None,
        description=(
            "Optional confirmation prompt. {command} and {device} are "
            "interpolated. Defaults to a derivation of `description`."
        ),
    )

    # The compiled pattern lives on a PrivateAttr so it's:
    # * not serialized by model_dump() / JSON (re.Pattern isn't JSONable)
    # * not part of equality (frozen=True compares fields only)
    # * still cached on the instance so re.search() is O(1) per call
    _compiled: re.Pattern[str] = PrivateAttr()

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        # Keep names safe for use in event payloads, log keys, and CLI
        # bypass arguments. Same character class the inventory uses, with
        # the same intent: predictable string-handling everywhere.
        if not re.fullmatch(r"[a-z0-9][a-z0-9_\-]{0,63}", v):
            raise ValueError(
                f"invalid guardrail name {v!r}: must match "
                "[a-z0-9][a-z0-9_-]{0,63}"
            )
        return v

    @field_validator("pattern")
    @classmethod
    def _validate_pattern(cls, v: str) -> str:
        # Catch malformed regexes at construction time, with the original
        # error message preserved so the user knows exactly what's wrong.
        try:
            re.compile(v)
        except re.error as exc:
            raise ValueError(f"invalid regex {v!r}: {exc}") from exc
        if not v:
            raise ValueError("guardrail pattern must not be empty")
        return v

    @field_validator("device_types")
    @classmethod
    def _validate_device_types(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if not v:
            raise ValueError(
                "device_types must contain at least one entry "
                f"(use ({DEVICE_TYPE_WILDCARD!r},) for 'all device types')"
            )
        seen: set[str] = set()
        for entry in v:
            if not isinstance(entry, str) or not entry:
                raise ValueError("device_types entries must be non-empty strings")
            if entry in seen:
                raise ValueError(f"duplicate device_type {entry!r}")
            seen.add(entry)
        # Stable order so two guardrails with the same fields hash equal
        # regardless of YAML ordering. Wildcard sorts first so it stays
        # visible in printed reprs.
        return tuple(sorted(v, key=lambda s: (s != DEVICE_TYPE_WILDCARD, s)))

    def model_post_init(self, _ctx: Any) -> None:
        # Compile once; we already validated the regex above so this can't
        # raise. ``re.IGNORECASE`` is intentionally NOT set: device CLI is
        # case-sensitive in practice (``Reload`` is not the same as
        # ``reload`` on every platform) and silently ignoring case would
        # produce false positives.
        object.__setattr__(self, "_compiled", re.compile(self.pattern))

    # Convenience helpers ---------------------------------------------------

    @property
    def compiled_pattern(self) -> re.Pattern[str]:
        """The pre-compiled :class:`re.Pattern` for this guardrail."""
        return self._compiled

    def applies_to(self, device_type: str | None) -> bool:
        """Return ``True`` if this rule should be evaluated for ``device_type``.

        ``None`` is treated as "unknown device type", which only matches the
        wildcard scope. This keeps unknown-device flows safe by default
        (you only get the rules that explicitly opt into "*").
        """
        if DEVICE_TYPE_WILDCARD in self.device_types:
            return True
        if device_type is None:
            return False
        return device_type in self.device_types

    def render_confirm_message(self, *, command: str, device: str) -> str:
        """Build the human-readable prompt shown for ``confirm`` matches.

        The default template is intentionally short — confirmation prompts
        live in interactive output and brevity drives signal-over-noise.
        """
        template = (
            self.confirm_message
            if self.confirm_message
            else f"{self.description} — proceed on {{device}}?"
        )
        # ``str.format_map`` so missing keys raise instead of silently
        # producing a broken message; we control both keys above.
        return template.format(command=command, device=device)


# ---------------------------------------------------------------------------
# Match + decision dataclasses
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class GuardrailMatch:
    """A single guardrail that matched a command.

    Attributes
    ----------
    guardrail
        The rule that fired.
    command
        The exact rendered command that was inspected. Stored verbatim so
        the prompt and event payload show the user what was actually about
        to run, not a paraphrase.
    span
        The ``(start, end)`` indices within ``command`` matched by the
        regex. Useful for the TUI to highlight the dangerous fragment.
    groups
        Captured groups from the regex (``()`` or ``(?P<name>)``). Stored
        as a tuple of strings; named groups appear in declaration order.
        Tests and prompt formatters can use this without re-running the
        regex.
    """

    guardrail: Guardrail
    command: str
    span: tuple[int, int]
    groups: tuple[str, ...] = ()


@dataclass(slots=True, frozen=True)
class GuardrailDecision:
    """The aggregated verdict for one command on one device.

    A command can match multiple guardrails (e.g. ``rm -rf /`` could
    plausibly match both a generic ``rm -rf`` rule and a more specific
    ``rm -rf /`` rule). The decision combines them:

    * If any match is ``block`` and is not bypassed → outcome is BLOCK.
    * Else if any match is ``confirm`` and is not bypassed → outcome is
      CONFIRM.
    * Else → outcome is ALLOW (warns are still recorded in ``matches``
      so the UI can surface them, but they don't gate execution).

    Attributes
    ----------
    outcome
        The action the engine should take.
    matches
        Every guardrail that matched, in registration order. Includes
        warns and bypassed rules so renderers/loggers can show the full
        picture. Empty when nothing matched.
    bypassed
        Names of matched guardrails that the policy's bypass list
        suppressed. Surfaced separately so audit logs distinguish "no
        rule matched" from "matched but explicitly waived".
    reason
        Human-readable summary suitable for log lines and prompts. For
        BLOCK outcomes this lists the blocking rule(s) by name. For
        CONFIRM it gives the description of the strictest match.
    """

    outcome: GuardrailOutcome
    matches: tuple[GuardrailMatch, ...] = ()
    bypassed: tuple[str, ...] = ()
    reason: str = ""

    @property
    def allowed(self) -> bool:
        """``True`` if the command should run without further action."""
        return self.outcome is GuardrailOutcome.ALLOW

    @property
    def needs_confirmation(self) -> bool:
        """``True`` if the engine must ask the user before proceeding."""
        return self.outcome is GuardrailOutcome.CONFIRM

    @property
    def blocked(self) -> bool:
        """``True`` if the command must not run."""
        return self.outcome is GuardrailOutcome.BLOCK
