"""Pydantic schema for terminalhack playbooks.

A playbook is a YAML document describing a sequence of *steps* (commands) to
run against a set of devices, optionally using Jinja2 templating, conditional
``when`` clauses, output capture (``register``), per-step timeouts, and named
``handlers`` triggered through ``notify``.

These models are the single source of truth for what a playbook *looks like*
on disk. The :mod:`terminalhack.playbook.loader` module is responsible for
turning raw YAML into validated instances of :class:`PlaybookModel`, and the
:mod:`terminalhack.playbook.engine` module then executes them.

Design notes
------------

* All models use ``extra="forbid"`` so typos in YAML keys (the most common
  user-facing mistake) are caught at load time with a precise error message
  instead of being silently ignored.
* Some fields accept either a string or a list of strings in YAML for
  ergonomics (``selectors: g:edge`` vs ``selectors: [g:edge, g:core]``);
  ``mode="before"`` validators normalise these.
* The ``on_failure`` field accepts both spellings ``on_failure`` and
  ``on_error`` via :class:`pydantic.AliasChoices` because the original
  pre-engine examples used ``on_error``. Both stay supported forever.
* The bare-string step shorthand (``- "show version"``) is handled in the
  loader, **not** here, so the model stays simple and bidirectional
  (``model.model_dump()`` round-trips cleanly).
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

# Identifiers that need to be referenced from Jinja2 expressions or notify:
# clauses must follow the strict identifier pattern (no spaces, no special
# chars). Same convention as the inventory module so cross-references stay
# unambiguous.
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_IDENTIFIER_DESC = (
    "must match " + _IDENTIFIER_RE.pattern + " "
    "(letters, digits, underscore, dot, hyphen; 1-64 chars)"
)

# Guardrail names live in their own, stricter namespace than the rest of the
# identifier system: lowercase only, no dots. This mirrors the validator on
# ``terminalhack.guardrails.models.Guardrail.name`` exactly, and is duplicated
# here on purpose to keep the playbook → guardrails import graph one-way (the
# engine imports guardrails, but models.py doesn't, which keeps playbook
# loading robust to changes in the guardrails subsystem). If the canonical
# regex over there changes, this comment exists so the next maintainer
# remembers to update both copies.
_GUARDRAIL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{0,63}$")
_GUARDRAIL_NAME_DESC = (
    "must match " + _GUARDRAIL_NAME_RE.pattern + " "
    "(lowercase, digits, underscore, hyphen; first char alphanumeric; 1-64 chars)"
)

# Step display names are looser: they only appear in events / logs / TUI,
# never in code paths. Allow any printable text up to 128 chars so the
# bare-string shorthand ``- show version`` works without forcing the user
# to write out an explicit name.
_DISPLAY_NAME_MAX = 128


def _validate_display_name(value: str, *, what: str) -> str:
    if not value or not value.strip():
        raise ValueError(f"{what} must not be empty")
    if len(value) > _DISPLAY_NAME_MAX:
        raise ValueError(
            f"{what} too long ({len(value)} chars; max {_DISPLAY_NAME_MAX})"
        )
    if any(ch in value for ch in "\n\r\t\x00"):
        raise ValueError(f"{what} must not contain newlines, tabs, or NUL")
    return value

OnFailure = Literal["abort", "continue"]
"""What to do when a step's command fails.

* ``abort``    - stop this device's playbook, mark device failed, but let
  other devices continue (mirrors the rest of the engine's "isolate failures
  per device" policy).
* ``continue`` - log the error, keep going to the next step. Useful for
  "best-effort" steps such as disabling pagers on devices where the command
  may not exist.
"""


class StepModel(BaseModel):
    """A single playbook step.

    Each step runs exactly one command per device, optionally gated by a
    ``when`` expression and optionally capturing output into a named variable
    via ``register`` so subsequent steps can reference it.
    """

    # ``populate_by_name=True`` lets tests construct steps via either the
    # alias (``register``) or the Python attribute (``register_as``) without
    # forcing one over the other.
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    name: str = Field(
        default="",
        description=(
            "Human-friendly step name (shown in events, logs, and the TUI). "
            "If empty, the engine derives one from the command's first line. "
            "Display only - any printable text up to 128 chars is allowed."
        ),
    )
    command: str = Field(
        ...,
        description="CLI command to run on the device.",
    )
    # The Python attribute is `register_as` to avoid shadowing
    # ``BaseModel.register`` (Pydantic warns on this), but the YAML / API
    # surface stays ``register: foo``.
    register_as: str | None = Field(
        default=None,
        alias="register",
        description=(
            "Variable name to bind this step's captured output to. The bound "
            "object exposes .stdout, .lines, .success, .duration_seconds, and "
            "more (see playbook.context.CapturedOutput)."
        ),
    )
    when: str | None = Field(
        default=None,
        description=(
            "Jinja2 expression; the step is skipped (StepSkipped event) "
            "unless this evaluates truthy. The full per-device context "
            "(device, vars, registered captures) is in scope."
        ),
    )
    timeout: float | None = Field(
        default=None,
        gt=0,
        description=(
            "Per-step timeout in seconds. Overrides the engine-wide command "
            "timeout when set. Hitting it counts as a step failure."
        ),
    )
    on_failure: OnFailure = Field(
        default="abort",
        validation_alias=AliasChoices("on_failure", "on_error"),
        description=(
            "What to do if this step fails. Accepts both 'on_failure' and "
            "the legacy 'on_error' spelling for backwards compatibility "
            "with pre-engine playbook examples."
        ),
    )
    tags: tuple[str, ...] = Field(
        default_factory=tuple,
        description=(
            "Step-level tags consumed by --tags / --skip-tags CLI filters. "
            "A step is included when (no --tags filter is set OR it has at "
            "least one matching tag) AND it has no tag in --skip-tags."
        ),
    )
    bypass_guardrails: tuple[str, ...] = Field(
        default_factory=tuple,
        description=(
            "Names of dangerous-command guardrails this step is allowed to "
            "violate. Layered on top of the run-wide --allow-guardrail CLI "
            "flag: a guardrail is bypassed if either source lists its name. "
            "Names must match the Guardrail.name format "
            "(lowercase, digits, underscore, hyphen; e.g. 'cisco-ios-reload'). "
            "Unknown names are accepted and become harmless no-ops, mirroring "
            "the CLI flag's behavior — the playbook author may not know which "
            "guardrails the operator has loaded."
        ),
    )
    notify: tuple[str, ...] = Field(
        default_factory=tuple,
        description=(
            "Names of handlers to fire after main steps finish for this "
            "device. Notifications only count when the step itself "
            "succeeded (skipped/failed steps notify nothing)."
        ),
    )

    # ------------------------------------------------------------------ validators

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        # An empty name is valid (engine will derive one from the command).
        if v == "":
            return v
        return _validate_display_name(v, what="step name")

    @field_validator("register_as")
    @classmethod
    def _validate_register(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if not _IDENTIFIER_RE.match(v):
            raise ValueError(f"invalid register name {v!r}: {_IDENTIFIER_DESC}")
        # Prevent shadowing of well-known context keys; mistakes here are
        # confusing because Jinja silently picks one.
        reserved = {"device", "vars", "groups", "playbook"}
        if v in reserved:
            raise ValueError(
                f"register name {v!r} shadows a reserved context key "
                f"({sorted(reserved)})"
            )
        return v

    @field_validator("command")
    @classmethod
    def _validate_command(cls, v: str) -> str:
        s = v.strip("\n").rstrip()
        if not s.strip():
            raise ValueError("step command must not be empty")
        # We deliberately keep internal whitespace (Jinja templates can
        # legitimately start with whitespace once rendered) but strip
        # trailing whitespace and surrounding blank lines.
        return s

    @field_validator("tags", "notify", "bypass_guardrails", mode="before")
    @classmethod
    def _coerce_str_list(cls, v: Any) -> Any:
        # Accept either ``tags: foo`` or ``tags: [foo, bar]`` in YAML.
        if v is None:
            return ()
        if isinstance(v, str):
            return (v,)
        return v

    @field_validator("tags", "notify")
    @classmethod
    def _validate_str_tuple(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for item in v:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("entries must be non-empty strings")
            if not _IDENTIFIER_RE.match(item):
                raise ValueError(f"invalid name {item!r}: {_IDENTIFIER_DESC}")
        # Preserve user order but deduplicate.
        seen: set[str] = set()
        out: list[str] = []
        for item in v:
            if item not in seen:
                seen.add(item)
                out.append(item)
        return tuple(out)

    @field_validator("bypass_guardrails")
    @classmethod
    def _validate_bypass_guardrails(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        # Separate validator from tags/notify because guardrail names use a
        # stricter character class. Catching a typo like "Cisco-Reload"
        # (uppercase) at load time is much friendlier than letting it pass
        # validation here only to silently fail to bypass anything at
        # runtime — the operator would just see the rule fire and have no
        # idea why their bypass list didn't help.
        for item in v:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("entries must be non-empty strings")
            if not _GUARDRAIL_NAME_RE.match(item):
                raise ValueError(
                    f"invalid guardrail name {item!r}: {_GUARDRAIL_NAME_DESC}"
                )
        seen: set[str] = set()
        out: list[str] = []
        for item in v:
            if item not in seen:
                seen.add(item)
                out.append(item)
        return tuple(out)

    # ------------------------------------------------------------------ helpers

    def step_label(self) -> str:
        """Stable, human-friendly identifier for events and logs.

        Used by the engine when populating ``CommandStart.step_name``.
        """
        if self.name:
            return self.name
        first = self.command.splitlines()[0].strip()
        return first[:60] or "<step>"


class HandlerModel(BaseModel):
    """A named command triggered after main steps via ``notify``.

    Handlers are deduplicated per device: if multiple steps notify the same
    handler, it still runs only once. They run in the order they appear in
    the ``handlers:`` list (Ansible-style), regardless of which step did the
    notifying.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., description="Handler identifier referenced from notify:.")
    command: str = Field(..., description="CLI command run when the handler fires.")
    timeout: float | None = Field(
        default=None,
        gt=0,
        description="Per-handler timeout in seconds (defaults to engine-wide value).",
    )

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        if not _IDENTIFIER_RE.match(v):
            raise ValueError(f"invalid handler name {v!r}: {_IDENTIFIER_DESC}")
        return v

    @field_validator("command")
    @classmethod
    def _validate_command(cls, v: str) -> str:
        s = v.strip("\n").rstrip()
        if not s.strip():
            raise ValueError("handler command must not be empty")
        return s


class PlaybookModel(BaseModel):
    """Top-level playbook document."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(
        default="",
        description=(
            "Playbook name. Used as the session label when the CLI does "
            "not pass an explicit --label."
        ),
    )
    description: str = Field(default="", description="Free-form description.")
    selectors: tuple[str, ...] = Field(
        default_factory=tuple,
        description=(
            "Default device selectors used when the CLI does not supply "
            "any. Strings follow the same DSL as the 'run' subcommand "
            "(g:NAME, t:TAG, NAME, '*', !TERM)."
        ),
    )
    tags: tuple[str, ...] = Field(
        default_factory=tuple,
        description=(
            "Playbook-level metadata tags (informational only; not "
            "involved in --tags filtering, which targets step.tags)."
        ),
    )
    vars: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Playbook variables. Values may themselves be Jinja2 templates "
            "and are rendered against {device, vars, groups, extra} before "
            "the first step runs."
        ),
    )
    steps: list[StepModel] = Field(
        ...,
        description="Ordered list of steps. Empty playbooks are an error.",
        min_length=1,
    )
    handlers: tuple[HandlerModel, ...] = Field(
        default_factory=tuple,
        description="Handlers fired via 'notify:' once main steps complete.",
    )

    @field_validator("selectors", "tags", mode="before")
    @classmethod
    def _coerce_str_list(cls, v: Any) -> Any:
        if v is None:
            return ()
        if isinstance(v, str):
            return (v,)
        return v

    @field_validator("selectors", "tags")
    @classmethod
    def _validate_str_tuple(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for item in v:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("entries must be non-empty strings")
        # Tags/selectors at the playbook level are user-facing display strings,
        # so we keep their original order (no dedup) - the worst case is a
        # cosmetic duplicate in --help output.
        return v

    @model_validator(mode="after")
    def _check_handler_refs(self) -> PlaybookModel:
        # Forbid duplicate handler names: notify -> handler is by name and
        # silent shadowing would be very confusing.
        handler_names = [h.name for h in self.handlers]
        if len(handler_names) != len(set(handler_names)):
            seen: set[str] = set()
            dupes = [n for n in handler_names if (n in seen) or seen.add(n)]  # type: ignore[func-returns-value]
            raise ValueError(f"duplicate handler names: {sorted(set(dupes))}")

        defined = set(handler_names)
        for i, step in enumerate(self.steps):
            for n in step.notify:
                if n not in defined:
                    raise ValueError(
                        f"step #{i} ({step.step_label()!r}) notifies unknown "
                        f"handler {n!r}; defined handlers: "
                        f"{sorted(defined) or '(none)'}"
                    )

        # Forbid duplicate register names across steps. Pydantic-level dedup
        # rather than runtime detection means the user gets the error at load
        # time, before any device is contacted.
        register_names = [s.register_as for s in self.steps if s.register_as]
        if len(register_names) != len(set(register_names)):
            seen2: set[str] = set()
            dupes2 = [n for n in register_names if (n in seen2) or seen2.add(n)]  # type: ignore[func-returns-value]
            raise ValueError(
                f"duplicate register names: {sorted(set(dupes2))}; each step "
                "must use a unique 'register:' value"
            )
        return self
