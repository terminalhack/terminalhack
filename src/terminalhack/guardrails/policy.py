"""Guardrail registry and evaluation policy.

This module is the engine-facing surface of the guardrails subsystem.

Two classes do almost all the work:

* :class:`GuardrailRegistry` — a frozen-after-construction collection of
  :class:`~terminalhack.guardrails.models.Guardrail` rules. Indexed by
  device type for O(1) lookup of "which rules apply to this command on
  this device?". Built-in defaults plus YAML extensions live here.

* :class:`GuardrailPolicy` — wraps a registry with operator policy:
  per-pattern bypass list, default ``confirm``-on-unknown behavior, and
  the optional :data:`ConfirmCallback` that gets invoked when the
  outcome is :attr:`~terminalhack.guardrails.models.GuardrailOutcome.CONFIRM`.

Why split them?
---------------
Tests want to construct a registry without a callback (pure data) and
the engine wants to construct a policy with a callback (pure side
effect). Separating them lets the two concerns evolve independently —
adding new policy knobs (auto-yes timeout, audit hooks) doesn't churn
the registry shape that user-facing YAML serializes against.

Design notes
------------
* **Order preservation.** Rules are evaluated in registration order so
  that when multiple rules match, the first one's name shows up first
  in the human-readable reason string. YAML extensions are appended
  after the built-ins, so user rules naturally come last unless the
  loader is told to prepend them.

* **No prompting in the registry.** :class:`GuardrailRegistry` is
  side-effect-free: it only ever returns matches and decisions. All
  prompting and TTY detection happens in :class:`GuardrailPolicy`,
  which takes a callback the caller supplies. This keeps test-doubles
  trivial — give the policy a stub callback that returns a fixed bool
  and you can drive every code path without monkeypatching `input()`.

* **Bypass scope.** The bypass list bypasses *matches*, not *commands*.
  A command that matches both a bypassed BLOCK rule and a non-bypassed
  CONFIRM rule still requires confirmation. This is the more
  conservative interpretation and it matches operator intuition: "I
  want to allow this specific dangerous command, not relax everything
  about it."
"""

from __future__ import annotations

from collections.abc import Awaitable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Protocol

from terminalhack.guardrails.models import (
    DEVICE_TYPE_WILDCARD,
    Guardrail,
    GuardrailDecision,
    GuardrailMatch,
    GuardrailOutcome,
    GuardrailSeverity,
)

# ---------------------------------------------------------------------------
# Confirmation callback protocol
# ---------------------------------------------------------------------------
#
# The callback can be sync or async. The engine awaits it inside an
# async step, but tests sometimes pass plain lambdas; we accept both
# and let the policy adapt.

ConfirmResult = bool | Awaitable[bool]
"""Return type of a :class:`ConfirmCallback`.

The awaitable branch isn't a runtime ``isinstance`` check — it's a
structural promise checked by ``hasattr(result, '__await__')`` inside
:meth:`GuardrailPolicy.consult`, which lets sync lambdas and async
functions both satisfy the protocol.
"""


class ConfirmCallback(Protocol):
    """Called when a command's outcome is :attr:`GuardrailOutcome.CONFIRM`.

    The callback receives the full :class:`GuardrailDecision` (so it can
    render a richer prompt with all matches, not just the strictest one)
    plus the device name and rendered command. It returns ``True`` to
    proceed and ``False`` to abort the step.

    Returning a coroutine is fine — the policy awaits the result if it
    is awaitable.
    """

    def __call__(
        self,
        *,
        decision: GuardrailDecision,
        device: str,
        command: str,
    ) -> ConfirmResult: ...


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


class GuardrailRegistry:
    """In-memory collection of guardrails indexed by device type.

    The registry is built once and then queried per command. It is
    *not* mutable after construction — extending it means constructing
    a new registry from the union of old + new rules. This keeps the
    instance hashable-equivalent (same rules → same behavior) and
    safe to share across tasks.

    Internal layout
    ---------------
    Two parallel structures:

    * ``_all`` — the rules in registration order (used for stable
      iteration in :meth:`__iter__` and for the wildcard scope).
    * ``_by_device`` — a dict from device-type string → tuple of rules
      that apply to that type. ``"*"`` is *not* a key here: wildcard
      rules are merged into every concrete-type lookup at query time
      via :meth:`for_device_type`. This lets us support unknown device
      types ("the operator added a custom platform") without
      pre-registering them.
    """

    def __init__(self, guardrails: Iterable[Guardrail] = ()) -> None:
        # Materialize once so subsequent iteration is deterministic
        # even if the caller passed a generator.
        rules = tuple(guardrails)
        self._validate_unique_names(rules)
        self._all: tuple[Guardrail, ...] = rules

        # Pre-bucket by concrete device type for fast lookup.
        # Wildcard rules are tracked separately and merged at query
        # time; this avoids duplicating them per-bucket and keeps the
        # by_device dict size bounded by the number of concrete types.
        by_device: dict[str, list[Guardrail]] = {}
        wildcard: list[Guardrail] = []
        for rule in rules:
            if DEVICE_TYPE_WILDCARD in rule.device_types:
                wildcard.append(rule)
            for dtype in rule.device_types:
                if dtype == DEVICE_TYPE_WILDCARD:
                    continue
                by_device.setdefault(dtype, []).append(rule)
        # Freeze inner lists to tuples so callers can't mutate them.
        self._by_device: dict[str, tuple[Guardrail, ...]] = {
            k: tuple(v) for k, v in by_device.items()
        }
        self._wildcard: tuple[Guardrail, ...] = tuple(wildcard)

    # -- construction helpers ------------------------------------------------

    @staticmethod
    def _validate_unique_names(rules: Sequence[Guardrail]) -> None:
        """Reject duplicate names early; later overrides should be explicit.

        Duplicate names break the bypass list (which entry should the
        bypass apply to?) and confuse audit logs. If a user wants to
        replace a built-in rule, they should explicitly construct a
        registry that omits it before adding the replacement.
        """
        seen: dict[str, int] = {}
        for idx, rule in enumerate(rules):
            if rule.name in seen:
                raise ValueError(
                    f"duplicate guardrail name {rule.name!r} "
                    f"at positions {seen[rule.name]} and {idx}"
                )
            seen[rule.name] = idx

    def extend(self, additional: Iterable[Guardrail]) -> GuardrailRegistry:
        """Return a new registry with ``additional`` rules appended.

        Convenience for the common "built-ins + user YAML" pattern.
        Raises if any added rule's name collides with an existing one.
        """
        return GuardrailRegistry((*self._all, *additional))

    # -- query API -----------------------------------------------------------

    def __iter__(self) -> Iterator[Guardrail]:
        return iter(self._all)

    def __len__(self) -> int:
        return len(self._all)

    @property
    def names(self) -> tuple[str, ...]:
        """Stable-ordered tuple of all rule names. Useful for ``--list``."""
        return tuple(rule.name for rule in self._all)

    def for_device_type(self, device_type: str | None) -> tuple[Guardrail, ...]:
        """All rules that apply to ``device_type``, in registration order.

        ``device_type=None`` returns only wildcard rules. An unknown
        concrete type ("custom_vendor") returns wildcard rules only,
        which keeps the default behavior safe: rules opt into "*" if
        they should apply universally.
        """
        if device_type is None:
            return self._wildcard
        concrete = self._by_device.get(device_type, ())
        if not concrete:
            return self._wildcard
        # Re-derive registration order across the union. ``self._all``
        # is the source of truth for ordering, so we filter it rather
        # than naively concatenating.
        applicable = set(concrete) | set(self._wildcard)
        return tuple(rule for rule in self._all if rule in applicable)

    def find_matches(
        self,
        *,
        command: str,
        device_type: str | None,
    ) -> tuple[GuardrailMatch, ...]:
        """Return every guardrail that matches ``command`` for the device.

        Pure function — does not consult the bypass list. The policy
        layer is responsible for filtering bypassed matches into the
        decision's ``bypassed`` field.
        """
        matches: list[GuardrailMatch] = []
        for rule in self.for_device_type(device_type):
            m = rule.compiled_pattern.search(command)
            if m is None:
                continue
            matches.append(
                GuardrailMatch(
                    guardrail=rule,
                    command=command,
                    span=m.span(),
                    groups=m.groups(),
                )
            )
        return tuple(matches)


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class GuardrailPolicy:
    """High-level guardrail evaluator with per-pattern bypass and prompt support.

    Attributes
    ----------
    registry
        The :class:`GuardrailRegistry` of rules to evaluate.
    bypass
        Set of guardrail names whose matches should be ignored. This is
        the "I know this rule will fire, I've already decided to allow
        it for this run" knob — surfaced via the CLI's
        ``--allow-guardrail NAME`` flag.
    confirm
        Optional callback invoked when a command's outcome is
        ``CONFIRM``. When ``None`` and a confirm match is encountered,
        the outcome is escalated to ``BLOCK`` with a clear reason
        string. This makes the no-callback case safe-by-default —
        unattended runs (cron, CI) can't accidentally proceed past a
        confirm rule because nobody answered.
    """

    registry: GuardrailRegistry
    bypass: frozenset[str] = frozenset()
    confirm: ConfirmCallback | None = None

    # -- core evaluation -----------------------------------------------------

    def evaluate(
        self,
        *,
        command: str,
        device_type: str | None,
        extra_bypass: Iterable[str] = (),
    ) -> GuardrailDecision:
        """Compute the decision for ``command`` *without* invoking the callback.

        Splitting evaluation from prompting is what lets tests cover
        every aggregation path without supplying a callback, and it
        lets the engine emit a ``GuardrailEvaluated`` event before the
        prompt happens (so the audit trail records the matches even if
        the user later cancels at the prompt).

        ``extra_bypass`` is unioned with the policy's :attr:`bypass`
        set for this single call only, so callers (the engine, in
        practice) can layer per-step or per-context bypasses on top of
        the run-wide CLI bypass without mutating the policy. The empty
        default keeps the common path allocation-free — we only build
        a new frozenset when the caller actually supplies extras.
        """
        # Avoid the frozenset allocation on the hot path (every step
        # consults the policy, and ``extra_bypass`` is empty for almost
        # every step). The truthiness check covers tuples, lists, sets,
        # and generators uniformly: an empty container short-circuits
        # to ``self.bypass``; anything non-empty pays for one frozenset
        # construction. A bare generator without ``__bool__`` would
        # bypass the optimisation, but every realistic caller supplies
        # a concrete sequence (StepModel.bypass_guardrails is a tuple).
        effective_bypass = (
            self.bypass | frozenset(extra_bypass) if extra_bypass else self.bypass
        )

        matches = self.registry.find_matches(
            command=command,
            device_type=device_type,
        )
        if not matches:
            return GuardrailDecision(
                outcome=GuardrailOutcome.ALLOW,
                matches=(),
                bypassed=(),
                reason="no guardrail matched",
            )

        # Partition matches by bypass status. We keep both groups in the
        # decision so renderers / loggers can show "we matched X but
        # bypassed it" and the user understands what would have fired.
        active: list[GuardrailMatch] = []
        bypassed_names: list[str] = []
        for match in matches:
            if match.guardrail.name in effective_bypass:
                bypassed_names.append(match.guardrail.name)
            else:
                active.append(match)

        outcome = self._aggregate_outcome(active)
        reason = self._build_reason(active=active, bypassed=bypassed_names, outcome=outcome)
        return GuardrailDecision(
            outcome=outcome,
            matches=tuple(matches),
            bypassed=tuple(bypassed_names),
            reason=reason,
        )

    async def consult(
        self,
        *,
        command: str,
        device: str,
        device_type: str | None,
        extra_bypass: Iterable[str] = (),
    ) -> GuardrailDecision:
        """Evaluate, then resolve any confirm prompt by invoking the callback.

        Returns a decision whose ``outcome`` is the *final* engine-facing
        verdict:

        * ``ALLOW`` if no rule fired or only warns matched.
        * ``ALLOW`` if a confirm rule fired and the callback returned
          ``True`` — the original matches are preserved in ``matches``
          for audit logging, but the outcome flips so the engine
          proceeds.
        * ``BLOCK`` if a confirm rule fired and the callback returned
          ``False`` (operator cancelled), or no callback is configured.
        * ``BLOCK`` if any non-bypassed rule was a hard block.

        The original pre-callback decision is *not* returned separately
        because all the information is already on the post-callback
        decision: ``matches`` and ``bypassed`` are unchanged, only
        ``outcome`` and ``reason`` reflect the callback's answer.

        ``extra_bypass`` is forwarded verbatim to :meth:`evaluate`; see
        that method for semantics. Per-step bypass declarations from
        the playbook engine flow through here.
        """
        decision = self.evaluate(
            command=command,
            device_type=device_type,
            extra_bypass=extra_bypass,
        )
        if not decision.needs_confirmation:
            return decision

        if self.confirm is None:
            # No way to ask, so we refuse. The reason string is updated
            # so the engine surfaces *why* (not just "blocked").
            return GuardrailDecision(
                outcome=GuardrailOutcome.BLOCK,
                matches=decision.matches,
                bypassed=decision.bypassed,
                reason=(
                    f"{decision.reason} (no confirm callback configured; "
                    "treating as block)"
                ),
            )

        result = self.confirm(decision=decision, device=device, command=command)
        # Accept either bool or awaitable-of-bool, since callers in
        # tests often use a plain lambda.
        approved = await result if hasattr(result, "__await__") else bool(result)

        if approved:
            return GuardrailDecision(
                outcome=GuardrailOutcome.ALLOW,
                matches=decision.matches,
                bypassed=decision.bypassed,
                reason=f"{decision.reason} (confirmed)",
            )
        return GuardrailDecision(
            outcome=GuardrailOutcome.BLOCK,
            matches=decision.matches,
            bypassed=decision.bypassed,
            reason=f"{decision.reason} (declined)",
        )

    # -- helpers -------------------------------------------------------------

    @staticmethod
    def _aggregate_outcome(
        active: Sequence[GuardrailMatch],
    ) -> GuardrailOutcome:
        """Combine the severities of all active (non-bypassed) matches.

        Block dominates confirm dominates warn. An empty active list is
        ALLOW because the only matches that survived were bypassed or
        warns.
        """
        if not active:
            return GuardrailOutcome.ALLOW
        severities = {m.guardrail.severity for m in active}
        if GuardrailSeverity.BLOCK in severities:
            return GuardrailOutcome.BLOCK
        if GuardrailSeverity.CONFIRM in severities:
            return GuardrailOutcome.CONFIRM
        # Only warns left.
        return GuardrailOutcome.ALLOW

    @staticmethod
    def _build_reason(
        *,
        active: Sequence[GuardrailMatch],
        bypassed: Sequence[str],
        outcome: GuardrailOutcome,
    ) -> str:
        """Compose a one-line summary suitable for logs and prompts."""
        if outcome is GuardrailOutcome.ALLOW and not active:
            base = "no guardrail enforced"
        elif outcome is GuardrailOutcome.BLOCK:
            blockers = [
                m.guardrail.name
                for m in active
                if m.guardrail.severity is GuardrailSeverity.BLOCK
            ]
            # Fall back to all active names if the strict subset is
            # empty (shouldn't happen given _aggregate_outcome rules,
            # but defensive — never want an empty reason).
            names = blockers or [m.guardrail.name for m in active]
            base = f"blocked by guardrail(s): {', '.join(names)}"
        elif outcome is GuardrailOutcome.CONFIRM:
            confirms = [
                m.guardrail.name
                for m in active
                if m.guardrail.severity is GuardrailSeverity.CONFIRM
            ]
            names = confirms or [m.guardrail.name for m in active]
            base = f"confirmation required: {', '.join(names)}"
        else:  # ALLOW with only-warn active matches
            warns = [m.guardrail.name for m in active]
            base = f"advisory match(es): {', '.join(warns)}"
        if bypassed:
            base = f"{base} [bypassed: {', '.join(bypassed)}]"
        return base

    # -- convenience constructors -------------------------------------------

    @classmethod
    def from_registry(
        cls,
        registry: GuardrailRegistry,
        *,
        bypass: Iterable[str] = (),
        confirm: ConfirmCallback | None = None,
    ) -> GuardrailPolicy:
        """Construct a policy with iterable bypass (frozen internally)."""
        return cls(
            registry=registry,
            bypass=frozenset(bypass),
            confirm=confirm,
        )
