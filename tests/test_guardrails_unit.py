"""Unit tests for the guardrail subsystem.

Scope
-----
Pure-data and pure-policy tests that don't touch the playbook engine,
the broker, or any I/O. The four modules under test:

* :mod:`terminalhack.guardrails.models` — Pydantic / dataclass shapes.
* :mod:`terminalhack.guardrails.policy` — registry + evaluation policy.
* :mod:`terminalhack.guardrails.builtins` — shipped default rules.
* :mod:`terminalhack.guardrails.loader` — YAML extension files.

End-to-end integration with the playbook engine lives in
``test_playbook_guardrails_e2e.py``; this file deliberately stops at the
policy boundary so failures here point at one specific module.

Conventions
-----------
* Sync tests where possible (most of the surface is sync). Only
  ``GuardrailPolicy.consult`` is async, and we test both sync and async
  callbacks for completeness.
* Helper builders at the top of the file keep individual tests focused
  on the assertion they care about — no test should spend more than a
  line or two preparing fixtures.
* We assert against ``GuardrailDecision.reason`` substrings rather than
  full strings so phrasing tweaks in the policy don't break the suite,
  but we still verify the load-bearing tokens (``confirmed``,
  ``declined``, ``no confirm callback``, etc.) the engine relies on.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

import pytest
from pydantic import ValidationError

from terminalhack.errors import GuardrailError
from terminalhack.guardrails.builtins import (
    BUILTIN_GUARDRAILS,
    CISCO_GUARDRAILS,
    EOS_GUARDRAILS,
    JUNOS_GUARDRAILS,
    LINUX_GUARDRAILS,
    builtin_registry,
)
from terminalhack.guardrails.loader import (
    load_guardrails_from_path,
    load_guardrails_from_str,
)
from terminalhack.guardrails.models import (
    DEVICE_TYPE_WILDCARD,
    Guardrail,
    GuardrailDecision,
    GuardrailMatch,
    GuardrailOutcome,
    GuardrailSeverity,
)
from terminalhack.guardrails.policy import (
    GuardrailPolicy,
    GuardrailRegistry,
)

# ===========================================================================
# Helper builders
# ===========================================================================


def make_rule(
    name: str,
    pattern: str,
    *,
    severity: GuardrailSeverity = GuardrailSeverity.CONFIRM,
    device_types: tuple[str, ...] = (DEVICE_TYPE_WILDCARD,),
    description: str = "test rule",
    confirm_message: str | None = None,
) -> Guardrail:
    """Concise factory; keeps the noise in test bodies down."""
    return Guardrail(
        name=name,
        description=description,
        pattern=pattern,
        device_types=device_types,
        severity=severity,
        confirm_message=confirm_message,
    )


def make_registry(*rules: Guardrail) -> GuardrailRegistry:
    return GuardrailRegistry(rules)


def make_policy(
    *rules: Guardrail,
    bypass: Iterable[str] = (),
    confirm: object | None = None,
) -> GuardrailPolicy:
    return GuardrailPolicy.from_registry(
        make_registry(*rules),
        bypass=bypass,
        confirm=confirm,  # type: ignore[arg-type]
    )


# ===========================================================================
# 1. Guardrail model: construction + validation
# ===========================================================================


class TestGuardrailModel:
    """Validation surface of the ``Guardrail`` Pydantic model."""

    def test_valid_construction_compiles_pattern(self) -> None:
        """Happy path: required fields + lazy regex compilation in post-init."""
        rule = make_rule("ok-name", r"^reload\b")
        # compiled_pattern is the public re-export of the cached _compiled.
        assert isinstance(rule.compiled_pattern, re.Pattern)
        # And it actually matches what the source string says it does —
        # catches any regression in the post-init wiring.
        assert rule.compiled_pattern.search("reload now") is not None

    def test_default_severity_is_confirm(self) -> None:
        """Most rules are confirms; the default reflects that."""
        assert make_rule("a", "x").severity is GuardrailSeverity.CONFIRM

    def test_default_device_types_is_wildcard(self) -> None:
        """Unspecified device_types means "applies everywhere"."""
        assert make_rule("a", "x").device_types == (DEVICE_TYPE_WILDCARD,)

    @pytest.mark.parametrize(
        "bad_name",
        [
            "Uppercase",          # no caps
            "-leading-dash",      # must start with [a-z0-9]
            "_underscore-start",  # same
            "trailing space ",    # whitespace
            "with.dot",           # no dots
            "a" * 65,             # too long (limit 64)
            "",                   # empty
        ],
    )
    def test_invalid_names_rejected(self, bad_name: str) -> None:
        """Name regex is the same character class the inventory uses."""
        with pytest.raises(ValidationError):
            make_rule(bad_name, "x")

    def test_empty_pattern_rejected(self) -> None:
        """Empty pattern would silently match every command — refuse it."""
        with pytest.raises(ValidationError):
            make_rule("a", "")

    def test_malformed_regex_rejected_with_original_message(self) -> None:
        """Malformed regex surfaces the underlying ``re.error`` message."""
        with pytest.raises(ValidationError) as excinfo:
            make_rule("a", "[unterminated")
        # Don't pin the exact message (Python releases tweak it), but the
        # validator promises to include "invalid regex" so users can grep
        # their YAML errors meaningfully.
        assert "invalid regex" in str(excinfo.value)

    def test_empty_device_types_rejected(self) -> None:
        """Empty tuple would silently disable the rule everywhere."""
        with pytest.raises(ValidationError):
            make_rule("a", "x", device_types=())

    def test_duplicate_device_types_rejected(self) -> None:
        """Duplicate types in the same rule are almost certainly a mistake."""
        with pytest.raises(ValidationError):
            make_rule("a", "x", device_types=("cisco_ios", "cisco_ios"))

    def test_device_types_normalized_with_wildcard_first(self) -> None:
        """Sorting normalizes equivalent rules so they hash and serialize alike."""
        rule = make_rule(
            "a", "x", device_types=("juniper_junos", DEVICE_TYPE_WILDCARD, "cisco_ios")
        )
        # Wildcard always leads, then concrete types in sorted order.
        assert rule.device_types == (DEVICE_TYPE_WILDCARD, "cisco_ios", "juniper_junos")

    def test_unknown_field_rejected(self) -> None:
        """``extra='forbid'`` catches typos in YAML before they silently drop."""
        with pytest.raises(ValidationError):
            Guardrail.model_validate(
                {
                    "name": "a",
                    "description": "d",
                    "pattern": "x",
                    "severityy": "warn",  # typo
                }
            )

    def test_frozen_disallows_mutation(self) -> None:
        """Frozen models are safe to share across tasks/threads."""
        rule = make_rule("a", "x")
        with pytest.raises(ValidationError):
            rule.severity = GuardrailSeverity.BLOCK  # type: ignore[misc]

    def test_compiled_pattern_is_case_sensitive(self) -> None:
        """We deliberately don't apply IGNORECASE — devices are case-sensitive."""
        rule = make_rule("a", r"reload")
        assert rule.compiled_pattern.search("Reload") is None
        assert rule.compiled_pattern.search("reload") is not None

    # -- applies_to ------------------------------------------------------

    def test_applies_to_wildcard_matches_everything(self) -> None:
        """Wildcard scope ignores the device-type argument entirely."""
        rule = make_rule("a", "x", device_types=(DEVICE_TYPE_WILDCARD,))
        assert rule.applies_to("cisco_ios")
        assert rule.applies_to("anything-goes")
        assert rule.applies_to(None)  # unknown device type still matches "*"

    def test_applies_to_concrete_only_matches_listed_types(self) -> None:
        """Concrete-only rules don't match other types or unknowns."""
        rule = make_rule("a", "x", device_types=("cisco_ios",))
        assert rule.applies_to("cisco_ios")
        assert not rule.applies_to("juniper_junos")
        # None means "device type unknown" → conservative no-match for
        # anything that didn't opt into the wildcard.
        assert not rule.applies_to(None)

    # -- render_confirm_message -----------------------------------------

    def test_render_confirm_message_default_template(self) -> None:
        """Default template uses the rule description + device interpolation."""
        rule = make_rule("a", "x", description="reboot the box")
        msg = rule.render_confirm_message(command="reload", device="r1")
        assert "reboot the box" in msg
        assert "r1" in msg

    def test_render_confirm_message_custom_template(self) -> None:
        """Custom template wins; both ``{command}`` and ``{device}`` interpolate."""
        rule = make_rule(
            "a",
            "x",
            confirm_message="Run {command} on {device}? Are you sure?",
        )
        msg = rule.render_confirm_message(command="reload", device="r1")
        assert msg == "Run reload on r1? Are you sure?"


# ===========================================================================
# 2. GuardrailDecision: predicate properties
# ===========================================================================


class TestGuardrailDecision:
    """Tiny helper class — just verify the predicate properties match outcome."""

    def test_allowed_property(self) -> None:
        d = GuardrailDecision(outcome=GuardrailOutcome.ALLOW)
        assert d.allowed
        assert not d.needs_confirmation
        assert not d.blocked

    def test_needs_confirmation_property(self) -> None:
        d = GuardrailDecision(outcome=GuardrailOutcome.CONFIRM)
        assert d.needs_confirmation
        assert not d.allowed
        assert not d.blocked

    def test_blocked_property(self) -> None:
        d = GuardrailDecision(outcome=GuardrailOutcome.BLOCK)
        assert d.blocked
        assert not d.allowed
        assert not d.needs_confirmation

    def test_default_fields_are_safe(self) -> None:
        """Empty matches/bypassed/reason are valid for the ALLOW path."""
        d = GuardrailDecision(outcome=GuardrailOutcome.ALLOW)
        assert d.matches == ()
        assert d.bypassed == ()
        assert d.reason == ""


# ===========================================================================
# 3. GuardrailRegistry: indexing, querying, immutability
# ===========================================================================


class TestGuardrailRegistry:
    """Tests for the in-memory rule index."""

    def test_empty_registry(self) -> None:
        """Constructible with zero rules; queries return empty tuples."""
        reg = make_registry()
        assert len(reg) == 0
        assert reg.names == ()
        assert reg.find_matches(command="anything", device_type="cisco_ios") == ()
        assert reg.for_device_type("cisco_ios") == ()

    def test_duplicate_names_rejected(self) -> None:
        """Duplicate names break the bypass list and audit logs."""
        a = make_rule("dup", "x")
        b = make_rule("dup", "y")
        with pytest.raises(ValueError, match="duplicate guardrail name 'dup'"):
            make_registry(a, b)

    def test_for_device_type_includes_wildcard(self) -> None:
        """Wildcard rules merge into every concrete-type query."""
        wildcard = make_rule("w", "x", device_types=(DEVICE_TYPE_WILDCARD,))
        cisco = make_rule("c", "y", device_types=("cisco_ios",))
        reg = make_registry(wildcard, cisco)
        assert set(reg.for_device_type("cisco_ios")) == {wildcard, cisco}

    def test_for_device_type_unknown_returns_only_wildcard(self) -> None:
        """Unknown device types still get wildcard rules — safe by default."""
        wildcard = make_rule("w", "x")
        cisco = make_rule("c", "y", device_types=("cisco_ios",))
        reg = make_registry(wildcard, cisco)
        assert reg.for_device_type("custom_vendor") == (wildcard,)

    def test_for_device_type_none_returns_only_wildcard(self) -> None:
        """``device_type=None`` (unknown) skips concrete-only rules."""
        wildcard = make_rule("w", "x")
        cisco = make_rule("c", "y", device_types=("cisco_ios",))
        reg = make_registry(wildcard, cisco)
        assert reg.for_device_type(None) == (wildcard,)

    def test_for_device_type_preserves_registration_order(self) -> None:
        """Order in :attr:`_all` wins over per-bucket interleaving."""
        c1 = make_rule("c1", "a", device_types=("cisco_ios",))
        wildcard = make_rule("w", "b")
        c2 = make_rule("c2", "c", device_types=("cisco_ios",))
        reg = make_registry(c1, wildcard, c2)
        # Re-derived from registration order, not bucket order.
        assert reg.for_device_type("cisco_ios") == (c1, wildcard, c2)

    def test_find_matches_returns_span_and_groups(self) -> None:
        """Match metadata is preserved verbatim for the TUI/CLI to render."""
        rule = make_rule("named", r"reload\s+in\s+(\d+)")
        reg = make_registry(rule)
        matches = reg.find_matches(command="reload in 5", device_type=None)
        assert len(matches) == 1
        m = matches[0]
        assert m.guardrail is rule
        assert m.command == "reload in 5"
        assert m.span == (0, 11)
        assert m.groups == ("5",)

    def test_find_matches_no_match(self) -> None:
        """No regex hit → empty tuple, not None or list."""
        reg = make_registry(make_rule("a", r"reload"))
        matches = reg.find_matches(command="show version", device_type=None)
        assert matches == ()

    def test_find_matches_multiple_matches_in_registration_order(self) -> None:
        """Two rules both fire; result preserves their registration order."""
        a = make_rule("a", r"reload")
        b = make_rule("b", r"in \d+")
        reg = make_registry(a, b)
        matches = reg.find_matches(command="reload in 5", device_type=None)
        assert [m.guardrail.name for m in matches] == ["a", "b"]

    def test_extend_returns_new_registry(self) -> None:
        """``extend`` is non-mutating; the original is untouched."""
        a = make_rule("a", "x")
        b = make_rule("b", "y")
        original = make_registry(a)
        extended = original.extend([b])
        assert len(original) == 1
        assert len(extended) == 2
        assert extended.names == ("a", "b")

    def test_extend_rejects_duplicate_names(self) -> None:
        """Extension rules collide with existing ones → fail loud."""
        a = make_rule("a", "x")
        original = make_registry(a)
        with pytest.raises(ValueError, match="duplicate guardrail name"):
            original.extend([make_rule("a", "y")])

    def test_iter_yields_rules_in_order(self) -> None:
        """``iter(registry)`` is a stable, ordered view of all rules."""
        a = make_rule("a", "x")
        b = make_rule("b", "y")
        reg = make_registry(a, b)
        assert list(reg) == [a, b]


# ===========================================================================
# 4. GuardrailPolicy.evaluate — synchronous aggregation paths
# ===========================================================================


class TestGuardrailPolicyEvaluate:
    """The pure-function branch of the policy: no callback, no I/O."""

    def test_no_matches_returns_allow(self) -> None:
        """Empty match set produces a clean ALLOW with explanatory reason."""
        policy = make_policy(make_rule("a", r"reload"))
        decision = policy.evaluate(command="show version", device_type=None)
        assert decision.outcome is GuardrailOutcome.ALLOW
        assert decision.matches == ()
        assert decision.bypassed == ()
        assert "no guardrail" in decision.reason

    def test_only_warns_returns_allow_but_lists_matches(self) -> None:
        """WARN matches don't gate execution but still appear in audit."""
        policy = make_policy(
            make_rule("audit", r"reload", severity=GuardrailSeverity.WARN)
        )
        decision = policy.evaluate(command="reload", device_type=None)
        assert decision.outcome is GuardrailOutcome.ALLOW
        assert len(decision.matches) == 1
        assert "advisory" in decision.reason

    def test_confirm_only_returns_confirm(self) -> None:
        """A single CONFIRM rule yields outcome CONFIRM."""
        policy = make_policy(
            make_rule("c", r"reload", severity=GuardrailSeverity.CONFIRM)
        )
        decision = policy.evaluate(command="reload", device_type=None)
        assert decision.outcome is GuardrailOutcome.CONFIRM
        assert "confirmation required" in decision.reason
        assert "c" in decision.reason  # rule name surfaced

    def test_block_dominates_confirm_and_warn(self) -> None:
        """Severity ladder: BLOCK wins over any other matching severity."""
        policy = make_policy(
            make_rule("warn", r"reload", severity=GuardrailSeverity.WARN),
            make_rule("conf", r"reload", severity=GuardrailSeverity.CONFIRM),
            make_rule("block", r"reload", severity=GuardrailSeverity.BLOCK),
        )
        decision = policy.evaluate(command="reload", device_type=None)
        assert decision.outcome is GuardrailOutcome.BLOCK
        # Reason should name the *blocking* rule(s) specifically.
        assert "block" in decision.reason
        assert "blocked by guardrail" in decision.reason

    def test_confirm_dominates_warn(self) -> None:
        """When no BLOCK fires, CONFIRM wins over WARN."""
        policy = make_policy(
            make_rule("warn", r"reload", severity=GuardrailSeverity.WARN),
            make_rule("conf", r"reload", severity=GuardrailSeverity.CONFIRM),
        )
        decision = policy.evaluate(command="reload", device_type=None)
        assert decision.outcome is GuardrailOutcome.CONFIRM

    def test_bypass_filters_matching_rule(self) -> None:
        """Policy bypass demotes a BLOCK to ALLOW (when nothing else matches)."""
        policy = make_policy(
            make_rule("danger", r"reload", severity=GuardrailSeverity.BLOCK),
            bypass=["danger"],
        )
        decision = policy.evaluate(command="reload", device_type=None)
        assert decision.outcome is GuardrailOutcome.ALLOW
        # The match is still reported, just on the bypassed side so audit
        # logs distinguish "no rule matched" from "rule matched + waived".
        assert len(decision.matches) == 1
        assert decision.bypassed == ("danger",)
        assert "bypassed: danger" in decision.reason

    def test_bypass_does_not_demote_other_matching_rule(self) -> None:
        """Bypassing one BLOCK doesn't waive a sibling CONFIRM that also fires."""
        policy = make_policy(
            make_rule("danger", r"reload", severity=GuardrailSeverity.BLOCK),
            make_rule("careful", r"reload", severity=GuardrailSeverity.CONFIRM),
            bypass=["danger"],
        )
        decision = policy.evaluate(command="reload", device_type=None)
        assert decision.outcome is GuardrailOutcome.CONFIRM
        assert decision.bypassed == ("danger",)

    def test_extra_bypass_unioned_for_single_call(self) -> None:
        """Per-step ``extra_bypass`` adds to policy bypass without mutating it."""
        policy = make_policy(
            make_rule("danger", r"reload", severity=GuardrailSeverity.BLOCK),
            bypass=(),  # nothing pre-bypassed
        )
        # Without extra_bypass: blocked.
        assert (
            policy.evaluate(command="reload", device_type=None).outcome
            is GuardrailOutcome.BLOCK
        )
        # With extra_bypass: allowed for this call only.
        decision = policy.evaluate(
            command="reload",
            device_type=None,
            extra_bypass=["danger"],
        )
        assert decision.outcome is GuardrailOutcome.ALLOW
        assert decision.bypassed == ("danger",)
        # Subsequent call without extra_bypass is unaffected → not mutated.
        assert (
            policy.evaluate(command="reload", device_type=None).outcome
            is GuardrailOutcome.BLOCK
        )

    def test_extra_bypass_empty_iterable_keeps_policy_bypass(self) -> None:
        """The empty-extra optimization path: passing ``()`` doesn't drop policy bypass."""
        policy = make_policy(
            make_rule("danger", r"reload", severity=GuardrailSeverity.BLOCK),
            bypass=["danger"],
        )
        decision = policy.evaluate(
            command="reload",
            device_type=None,
            extra_bypass=(),  # explicitly empty
        )
        assert decision.outcome is GuardrailOutcome.ALLOW
        assert decision.bypassed == ("danger",)

    def test_device_type_routing(self) -> None:
        """A rule scoped to cisco shouldn't fire for juniper, even on the same command."""
        policy = make_policy(
            make_rule(
                "cisco-only",
                r"reload",
                severity=GuardrailSeverity.BLOCK,
                device_types=("cisco_ios",),
            )
        )
        cisco = policy.evaluate(command="reload", device_type="cisco_ios")
        junos = policy.evaluate(command="reload", device_type="juniper_junos")
        assert cisco.outcome is GuardrailOutcome.BLOCK
        assert junos.outcome is GuardrailOutcome.ALLOW


# ===========================================================================
# 5. GuardrailPolicy.consult — async branch with confirm callback
# ===========================================================================


class TestGuardrailPolicyConsult:
    """``consult`` resolves CONFIRM by calling the callback (sync or async)."""

    async def test_allow_passes_through(self) -> None:
        """ALLOW outcome: callback never invoked, decision unchanged."""
        called = False

        def cb(*, decision: GuardrailDecision, device: str, command: str) -> bool:
            nonlocal called
            called = True
            return True

        policy = make_policy(
            make_rule("a", r"reload"),
            confirm=cb,
        )
        decision = await policy.consult(
            command="show version",
            device="r1",
            device_type=None,
        )
        assert decision.outcome is GuardrailOutcome.ALLOW
        assert called is False

    async def test_block_passes_through_without_calling_back(self) -> None:
        """BLOCK never consults the callback — confirmation can't undo a block."""
        called = False

        def cb(*, decision: GuardrailDecision, device: str, command: str) -> bool:
            nonlocal called
            called = True
            return True

        policy = make_policy(
            make_rule("d", r"reload", severity=GuardrailSeverity.BLOCK),
            confirm=cb,
        )
        decision = await policy.consult(
            command="reload",
            device="r1",
            device_type=None,
        )
        assert decision.outcome is GuardrailOutcome.BLOCK
        assert called is False

    async def test_confirm_with_no_callback_escalates_to_block(self) -> None:
        """No callback → safe-by-default refusal; reason explains why."""
        policy = make_policy(
            make_rule("c", r"reload"),
            confirm=None,  # explicitly absent
        )
        decision = await policy.consult(
            command="reload",
            device="r1",
            device_type=None,
        )
        assert decision.outcome is GuardrailOutcome.BLOCK
        assert "no confirm callback configured" in decision.reason
        assert "treating as block" in decision.reason
        # Original matches are preserved so audit logs see why we refused.
        assert len(decision.matches) == 1

    async def test_confirm_with_sync_yes_returns_allow(self) -> None:
        """Sync callback returning True flips outcome to ALLOW."""
        policy = make_policy(
            make_rule("c", r"reload"),
            confirm=lambda **_: True,
        )
        decision = await policy.consult(
            command="reload",
            device="r1",
            device_type=None,
        )
        assert decision.outcome is GuardrailOutcome.ALLOW
        # Audit trail intact: matches preserved, reason annotated.
        assert len(decision.matches) == 1
        assert "(confirmed)" in decision.reason

    async def test_confirm_with_sync_no_returns_block(self) -> None:
        """Sync callback returning False flips outcome to BLOCK with `(declined)`."""
        policy = make_policy(
            make_rule("c", r"reload"),
            confirm=lambda **_: False,
        )
        decision = await policy.consult(
            command="reload",
            device="r1",
            device_type=None,
        )
        assert decision.outcome is GuardrailOutcome.BLOCK
        assert "(declined)" in decision.reason

    async def test_confirm_with_async_callback(self) -> None:
        """Async callbacks are awaited — no need for a sync wrapper."""

        async def cb(
            *, decision: GuardrailDecision, device: str, command: str
        ) -> bool:
            return True

        policy = make_policy(make_rule("c", r"reload"), confirm=cb)
        decision = await policy.consult(
            command="reload",
            device="r1",
            device_type=None,
        )
        assert decision.outcome is GuardrailOutcome.ALLOW
        assert "(confirmed)" in decision.reason

    async def test_callback_receives_decision_device_command(self) -> None:
        """Callback signature contract: the three keyword args are populated."""
        captured: dict[str, object] = {}

        def cb(*, decision: GuardrailDecision, device: str, command: str) -> bool:
            captured["outcome"] = decision.outcome
            captured["matches"] = len(decision.matches)
            captured["device"] = device
            captured["command"] = command
            return True

        policy = make_policy(make_rule("c", r"reload"), confirm=cb)
        await policy.consult(
            command="reload now",
            device="edge-router-7",
            device_type=None,
        )
        assert captured == {
            "outcome": GuardrailOutcome.CONFIRM,
            "matches": 1,
            "device": "edge-router-7",
            "command": "reload now",
        }

    async def test_consult_forwards_extra_bypass(self) -> None:
        """Per-step bypass plumbed through ``consult`` reaches ``evaluate``."""

        def cb(**_: object) -> bool:  # would be called if confirm survives bypass
            pytest.fail("callback should not run when bypass demotes the match")

        policy = make_policy(
            make_rule("c", r"reload"),
            confirm=cb,
        )
        decision = await policy.consult(
            command="reload",
            device="r1",
            device_type=None,
            extra_bypass=["c"],
        )
        assert decision.outcome is GuardrailOutcome.ALLOW
        assert decision.bypassed == ("c",)


# ===========================================================================
# 6. Built-in registry: shape + concrete pattern behavior
# ===========================================================================


class TestBuiltinRegistry:
    """Spot-check the shipped defaults so regressions surface here, not in prod."""

    def test_builtin_registry_returns_fresh_instance(self) -> None:
        """Each call constructs a new registry — no shared mutable state."""
        a = builtin_registry()
        b = builtin_registry()
        assert a is not b
        # ...but they wrap the same logical rule set.
        assert a.names == b.names

    def test_builtin_registry_contains_all_families(self) -> None:
        """Smoke check: every per-family list is exposed by the umbrella."""
        names = set(builtin_registry().names)
        for family in (CISCO_GUARDRAILS, JUNOS_GUARDRAILS, EOS_GUARDRAILS, LINUX_GUARDRAILS):
            for rule in family:
                assert rule.name in names

    def test_builtin_count_matches_aggregated_tuple(self) -> None:
        """Sanity: the registry size equals ``BUILTIN_GUARDRAILS`` length."""
        assert len(builtin_registry()) == len(BUILTIN_GUARDRAILS)

    # -- per-rule pattern checks -----------------------------------------
    #
    # Each test below targets one rule and exercises both a positive
    # (should match) and at least one negative (must not match) case so
    # we catch over-matching regressions, not just under-matching.

    def test_cisco_write_erase_matches(self) -> None:
        reg = builtin_registry()
        assert reg.find_matches(
            command="write erase",
            device_type="cisco_ios",
        )
        assert reg.find_matches(
            command="erase startup-config",
            device_type="cisco_ios",
        )

    def test_cisco_write_erase_does_not_match_partial(self) -> None:
        """Anchored at start; mid-string occurrence (e.g. comment) is ignored."""
        reg = builtin_registry()
        assert not reg.find_matches(
            command="show write erase logs",
            device_type="cisco_ios",
        )

    def test_cisco_reload_matches_variants(self) -> None:
        reg = builtin_registry()
        for cmd in ("reload", "reload in 5", "reload at 03:00"):
            assert reg.find_matches(command=cmd, device_type="cisco_ios"), cmd

    def test_cisco_reload_does_not_match_no_reload(self) -> None:
        """``no reload`` is config negation, not a reboot."""
        reg = builtin_registry()
        assert not reg.find_matches(
            command="no reload",
            device_type="cisco_ios",
        )

    def test_cisco_no_router_matches_protocols(self) -> None:
        reg = builtin_registry()
        for proto in ("bgp 65000", "ospf 1", "isis", "eigrp 100"):
            assert reg.find_matches(
                command=f"no router {proto}",
                device_type="cisco_ios",
            ), proto

    def test_cisco_rule_does_not_apply_to_juniper(self) -> None:
        """Per-family scoping: cisco rules silent on junos."""
        reg = builtin_registry()
        assert not reg.find_matches(
            command="reload",
            device_type="juniper_junos",
        )

    def test_junos_zeroize_blocks(self) -> None:
        reg = builtin_registry()
        matches = reg.find_matches(
            command="request system zeroize",
            device_type="juniper_junos",
        )
        assert matches
        assert matches[0].guardrail.severity is GuardrailSeverity.BLOCK

    def test_junos_request_reboot_variants(self) -> None:
        reg = builtin_registry()
        for op in ("reboot", "halt", "power-off"):
            assert reg.find_matches(
                command=f"request system {op}",
                device_type="juniper_junos",
            ), op

    def test_eos_reload_matches_only_on_arista(self) -> None:
        reg = builtin_registry()
        assert reg.find_matches(command="reload", device_type="arista_eos")
        # Cisco/IOS reload rule shouldn't fire on arista (different name).
        names = {
            m.guardrail.name
            for m in reg.find_matches(command="reload", device_type="arista_eos")
        }
        assert "eos-reload" in names
        assert "cisco-reload" not in names

    def test_linux_rm_rootfs_blocks_dangerous_targets(self) -> None:
        reg = builtin_registry()
        for cmd in (
            "rm -rf /",
            "rm -rf /etc",
            "rm -rf /etc/ssh",
            "rm -rf /var/lib/postgresql",
            "rm -rf /usr/local",
        ):
            matches = reg.find_matches(command=cmd, device_type="linux")
            assert matches, cmd
            # All these should land on the BLOCK rung.
            assert any(
                m.guardrail.severity is GuardrailSeverity.BLOCK for m in matches
            ), cmd

    def test_linux_rm_rootfs_allows_safe_targets(self) -> None:
        """``/tmp/foo`` and ``./local`` aren't in the dangerous-prefix list."""
        reg = builtin_registry()
        for cmd in ("rm -rf /tmp/foo", "rm -rf ./build", "rm -rf my-dir"):
            assert not reg.find_matches(command=cmd, device_type="linux"), cmd

    def test_linux_dd_blocks_block_devices(self) -> None:
        reg = builtin_registry()
        for cmd in (
            "dd if=image.iso of=/dev/sda",
            "dd if=/dev/zero of=/dev/nvme0n1 bs=1M",
        ):
            matches = reg.find_matches(command=cmd, device_type="linux")
            assert matches, cmd

    def test_linux_dd_does_not_match_file_target(self) -> None:
        """``of=./out`` is benign; only block-device targets fire."""
        reg = builtin_registry()
        assert not reg.find_matches(
            command="dd if=image.iso of=./out",
            device_type="linux",
        )

    def test_linux_power_control_matches_with_sudo(self) -> None:
        reg = builtin_registry()
        for cmd in ("reboot", "sudo reboot", "shutdown -h now", "sudo poweroff"):
            assert reg.find_matches(command=cmd, device_type="linux"), cmd

    def test_linux_mkfs_confirms(self) -> None:
        reg = builtin_registry()
        matches = reg.find_matches(command="mkfs.ext4 /dev/sda1", device_type="linux")
        assert matches
        assert matches[0].guardrail.severity is GuardrailSeverity.CONFIRM

    def test_severity_mix_is_realistic(self) -> None:
        """Sanity: at least one BLOCK and at least one CONFIRM ship by default."""
        sevs = {r.severity for r in BUILTIN_GUARDRAILS}
        assert GuardrailSeverity.BLOCK in sevs
        assert GuardrailSeverity.CONFIRM in sevs


# ===========================================================================
# 7. YAML loader: positive paths + every error format
# ===========================================================================


class TestGuardrailLoader:
    """The loader's job is to surface crisp errors; we test each branch."""

    # -- positive paths --------------------------------------------------

    def test_empty_file_returns_empty_tuple(self) -> None:
        """Empty YAML is legal: user explicitly opted out of extensions."""
        assert load_guardrails_from_str("") == ()

    def test_bare_list_top_level(self) -> None:
        """The minimal "I just want to add rules" form."""
        text = """
- name: simple
  description: simple rule
  pattern: ^reload\\b
  severity: confirm
"""
        rules = load_guardrails_from_str(text)
        assert len(rules) == 1
        assert rules[0].name == "simple"
        assert rules[0].severity is GuardrailSeverity.CONFIRM

    def test_mapping_with_guardrails_key(self) -> None:
        """Wrapped form leaves room for future ``version:`` / ``defaults:`` keys."""
        text = """
guardrails:
  - name: a
    description: rule a
    pattern: foo
  - name: b
    description: rule b
    pattern: bar
    severity: block
"""
        rules = load_guardrails_from_str(text)
        assert [r.name for r in rules] == ["a", "b"]
        assert rules[1].severity is GuardrailSeverity.BLOCK

    def test_device_types_loaded_as_tuple(self) -> None:
        """YAML lists round-trip into the model's tuple field."""
        text = """
- name: scoped
  description: cisco-only
  pattern: ^reload\\b
  device_types: ["cisco_ios", "cisco_xr"]
"""
        rules = load_guardrails_from_str(text)
        assert rules[0].device_types == ("cisco_ios", "cisco_xr")

    # -- error paths -----------------------------------------------------

    def test_invalid_yaml_raises_with_source(self) -> None:
        """Source-aware error message helps users locate broken files."""
        with pytest.raises(GuardrailError, match="invalid YAML"):
            load_guardrails_from_str("[unclosed", source="rules.yml")

    def test_top_level_scalar_rejected(self) -> None:
        """Scalars at the root aren't a valid shape."""
        with pytest.raises(GuardrailError, match="top-level YAML"):
            load_guardrails_from_str("just_a_string")

    def test_mapping_without_guardrails_key_rejected(self) -> None:
        """The wrapped form must use the ``guardrails:`` key by name."""
        text = "rules:\n  - name: x\n"
        with pytest.raises(GuardrailError, match="'guardrails:' key"):
            load_guardrails_from_str(text)

    def test_guardrails_key_not_a_list_rejected(self) -> None:
        """Single-rule shorthand isn't supported under the wrapped form."""
        text = "guardrails:\n  name: x\n"
        with pytest.raises(GuardrailError, match="'guardrails' must be a list"):
            load_guardrails_from_str(text)

    def test_non_dict_entry_rejected_with_index(self) -> None:
        """Each entry must be a mapping; index helps users find the bad one."""
        text = """
- name: ok
  description: ok
  pattern: x
- "not a dict"
"""
        with pytest.raises(GuardrailError) as excinfo:
            load_guardrails_from_str(text)
        msg = str(excinfo.value)
        assert "guardrails.1" in msg
        assert "must be a mapping" in msg

    def test_validation_error_formatted_with_index_and_loc(self) -> None:
        """Pydantic errors reformatted into the loader's flat human form."""
        text = """
- name: BadName
  description: bad
  pattern: x
"""
        with pytest.raises(GuardrailError) as excinfo:
            load_guardrails_from_str(text, source="rules.yml")
        msg = str(excinfo.value)
        assert "invalid guardrail at index 0" in msg
        assert "rules.yml" in msg
        # The field name should appear in the error for traceability.
        assert "name" in msg

    def test_load_from_path_missing_file(self, tmp_path: Path) -> None:
        """Missing file produces a path-aware GuardrailError, not a raw OSError."""
        with pytest.raises(GuardrailError, match="not found"):
            load_guardrails_from_path(tmp_path / "does-not-exist.yml")

    def test_load_from_path_success(self, tmp_path: Path) -> None:
        """End-to-end: write a file, read it, get back the parsed rules."""
        rules_file = tmp_path / "rules.yml"
        rules_file.write_text(
            """
- name: from-disk
  description: loaded from disk
  pattern: ^show\\b
""",
            encoding="utf-8",
        )
        rules = load_guardrails_from_path(rules_file)
        assert len(rules) == 1
        assert rules[0].name == "from-disk"


# ===========================================================================
# 8. Cross-module integration: built-ins + extensions through a policy
# ===========================================================================


class TestBuiltinsExtendedThroughPolicy:
    """Verifies the registry/loader/policy compose as the CLI will use them."""

    async def test_user_extension_layered_on_built_ins(self) -> None:
        """Loader output + built-in registry + policy = end-to-end behavior."""
        text = """
- name: prod-config-replace
  description: Replaces running-config wholesale
  pattern: ^configure\\s+replace\\s+
  device_types: ["cisco_ios"]
  severity: confirm
"""
        extensions = load_guardrails_from_str(text)
        registry = builtin_registry().extend(extensions)
        # Built-in still fires.
        block_decision = GuardrailPolicy.from_registry(registry).evaluate(
            command="write erase",
            device_type="cisco_ios",
        )
        assert block_decision.outcome is GuardrailOutcome.BLOCK

        # Extension also fires — and respects the configured callback.
        async def yes(**_: object) -> bool:
            return True

        policy = GuardrailPolicy.from_registry(registry, confirm=yes)
        ext_decision = await policy.consult(
            command="configure replace flash:backup",
            device="r1",
            device_type="cisco_ios",
        )
        assert ext_decision.outcome is GuardrailOutcome.ALLOW
        assert "(confirmed)" in ext_decision.reason

    def test_extension_collision_with_builtin_rejected(self) -> None:
        """Same-name override must be explicit — user must drop the built-in first."""
        # Re-use a built-in name to force the collision.
        clash = make_rule(name="cisco-reload", pattern="x", device_types=("cisco_ios",))
        with pytest.raises(ValueError, match="duplicate guardrail name"):
            builtin_registry().extend([clash])


# ===========================================================================
# 9. Sanity: GuardrailMatch is what the policy actually returns
# ===========================================================================


def test_guardrail_match_round_trip_through_policy() -> None:
    """``find_matches`` → ``evaluate`` preserves the same GuardrailMatch shape.

    Catches accidental rewriting of matches between layers (which would
    break the engine's audit-event payload).
    """
    rule = make_rule("named", r"reload\s+in\s+(\d+)")
    policy = make_policy(rule)
    decision = policy.evaluate(command="reload in 7", device_type=None)
    assert decision.outcome is GuardrailOutcome.CONFIRM
    assert len(decision.matches) == 1
    m = decision.matches[0]
    assert isinstance(m, GuardrailMatch)
    assert m.guardrail is rule
    assert m.span == (0, 11)
    assert m.groups == ("7",)
