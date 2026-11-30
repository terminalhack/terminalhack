"""Tests for ``terminalhack.cli.guardrails``.

These tests cover the CLI-side glue layer only. The decision logic itself
lives in :mod:`terminalhack.guardrails` and is exercised exhaustively in
:mod:`tests.test_guardrails_unit`. Here we verify three things:

1. **Flag → policy translation** is deterministic and rejects bad input
   loudly (typer.Exit with code 2) before any SSH session opens.
2. **Confirm-callback selection** maps the four operator scenarios
   (--yes / interactive TTY / non-TTY / disabled) to the correct
   callback object.
3. **Rich prompt rendering** produces output the operator can act on
   (command, every matching rule, severity).
"""

from __future__ import annotations

import io
from collections.abc import Iterable
from pathlib import Path

import pytest
import typer
from rich.console import Console

from terminalhack.cli.guardrails import (
    _make_rich_prompt,
    _split_csv_names,
    build_guardrail_policy,
    collect_guardrail_kwargs,
)
from terminalhack.guardrails.builtins import builtin_registry
from terminalhack.guardrails.models import (
    Guardrail,
    GuardrailDecision,
    GuardrailMatch,
    GuardrailOutcome,
    GuardrailSeverity,
)
from terminalhack.guardrails.policy import GuardrailPolicy

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_decision(
    *,
    outcome: GuardrailOutcome = GuardrailOutcome.CONFIRM,
    rules: Iterable[Guardrail] | None = None,
    command: str = "rm -rf /",
) -> GuardrailDecision:
    """Build a decision with realistic match data for prompt rendering."""
    if rules is None:
        rules = (
            Guardrail(
                name="rm-rf-root",
                pattern=r"rm\s+-rf\s+/",
                severity=GuardrailSeverity.CONFIRM,
                description="Recursive delete from root",
                device_types=("linux",),
            ),
        )
    matches = tuple(
        GuardrailMatch(
            guardrail=rule,
            command=command,
            span=(0, len(command)),
            groups=(),
        )
        for rule in rules
    )
    return GuardrailDecision(
        outcome=outcome,
        matches=matches,
        bypassed=(),
        reason="; ".join(
            f"{m.guardrail.name}({m.guardrail.severity.value})" for m in matches
        ),
    )


# ---------------------------------------------------------------------------
# build_guardrail_policy
# ---------------------------------------------------------------------------


class TestBuildGuardrailPolicy:
    """Verify the flag-translation entry point."""

    def test_disabled_returns_none(self) -> None:
        # The engine treats None as "no guardrails wired"; this is the
        # only path that should return None and it must do so without
        # touching the registry, the filesystem, or stdin.
        assert build_guardrail_policy(enabled=False) is None

    def test_enabled_default_returns_policy(self) -> None:
        policy = build_guardrail_policy(enabled=True, interactive=False)
        assert isinstance(policy, GuardrailPolicy)
        # No extensions, no bypass, no callback in non-interactive mode.
        assert policy.bypass == frozenset()
        assert policy.confirm is None

    def test_auto_confirm_installs_always_yes_callback(self) -> None:
        # We don't peek at the function identity (it could be wrapped in
        # the future); instead we verify behaviour: the callback must
        # return True regardless of inputs.
        policy = build_guardrail_policy(enabled=True, auto_confirm=True)
        assert policy is not None
        assert policy.confirm is not None
        result = _await(
            policy.confirm(
                decision=_make_decision(),
                device="r1",
                command="rm -rf /",
            )
        )
        assert result is True

    def test_interactive_mode_installs_callable(self) -> None:
        policy = build_guardrail_policy(enabled=True, interactive=True)
        assert policy is not None
        # Just verify *some* callback was installed; the actual prompt
        # behaviour is covered by TestRichPrompt below.
        assert policy.confirm is not None

    def test_non_interactive_no_yes_yields_no_callback(self) -> None:
        # This is the safe-by-default branch for piped/CI runs: any
        # CONFIRM rule will escalate to BLOCK because there's no way
        # to ask the operator.
        policy = build_guardrail_policy(enabled=True, interactive=False)
        assert policy is not None
        assert policy.confirm is None

    def test_extension_file_loaded(self, tmp_path: Path) -> None:
        ext_yaml = tmp_path / "extra.yaml"
        ext_yaml.write_text(
            """
            - name: forbid-shutdown
              pattern: '^shutdown'
              severity: block
              description: No shutdowns from automation
              device_types: ['*']
            """,
            encoding="utf-8",
        )
        policy = build_guardrail_policy(
            enabled=True,
            extension_paths=(ext_yaml,),
            interactive=False,
        )
        assert policy is not None
        assert "forbid-shutdown" in policy.registry.names

    def test_invalid_extension_file_exits_with_usage_code(
        self, tmp_path: Path
    ) -> None:
        bad = tmp_path / "broken.yaml"
        bad.write_text("not: [a, valid, list", encoding="utf-8")
        with pytest.raises(typer.Exit) as exc_info:
            build_guardrail_policy(
                enabled=True,
                extension_paths=(bad,),
                interactive=False,
            )
        # Exit 2 = CLI usage error; distinguishes from runtime failures.
        assert exc_info.value.exit_code == 2

    def test_collision_with_builtin_exits_with_usage_code(
        self, tmp_path: Path
    ) -> None:
        # Pick any rule we know is in the built-in registry and try to
        # redefine it via extension; the loader should reject it rather
        # than silently override (silent overrides of safety rules is
        # the exact failure mode guardrails exist to prevent).
        existing = builtin_registry().names[0]
        ext_yaml = tmp_path / "dup.yaml"
        ext_yaml.write_text(
            f"""
            - name: {existing}
              pattern: 'whatever'
              severity: warn
              description: collision
              device_types: ['*']
            """,
            encoding="utf-8",
        )
        with pytest.raises(typer.Exit) as exc_info:
            build_guardrail_policy(
                enabled=True,
                extension_paths=(ext_yaml,),
                interactive=False,
            )
        assert exc_info.value.exit_code == 2

    def test_unknown_bypass_name_exits_with_usage_code(self) -> None:
        # Typo defence: if the user writes ``--allow-guardrail rm-rf-roob``
        # (missing trailing 't') they should get a hard error, not a
        # silent no-op that lets the bypass-they-wanted not fire.
        with pytest.raises(typer.Exit) as exc_info:
            build_guardrail_policy(
                enabled=True,
                bypass=("definitely-not-a-real-rule-name",),
                interactive=False,
            )
        assert exc_info.value.exit_code == 2

    def test_known_bypass_name_is_accepted(self) -> None:
        existing = builtin_registry().names[0]
        policy = build_guardrail_policy(
            enabled=True,
            bypass=(existing,),
            interactive=False,
        )
        assert policy is not None
        assert existing in policy.bypass


# ---------------------------------------------------------------------------
# Rich confirmation prompt
# ---------------------------------------------------------------------------


class TestRichPrompt:
    """The rich prompt is operator-facing UI; verify what it renders."""

    def test_prompt_renders_command_and_rules(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Capture stderr-bound Rich output into a buffer so we can
        # assert on the rendered text. ``record=True`` would also work
        # but a StringIO is closer to what an operator sees.
        buf = io.StringIO()
        console = Console(file=buf, force_terminal=False, width=120)

        # Stub Confirm.ask via monkeypatch so the test is hermetic. The
        # callback uses asyncio.to_thread → Confirm.ask, so we patch the
        # symbol the callback resolves at call-time.
        monkeypatch.setattr(
            "terminalhack.cli.guardrails.Confirm.ask",
            lambda *args, **kwargs: True,
        )

        callback = _make_rich_prompt(console)
        decision = _make_decision(
            rules=(
                Guardrail(
                    name="rm-rf-root",
                    pattern=r"rm\s+-rf\s+/",
                    severity=GuardrailSeverity.CONFIRM,
                    description="Recursive delete from root",
                    device_types=("linux",),
                ),
                Guardrail(
                    name="format-disk",
                    pattern=r"mkfs\.",
                    severity=GuardrailSeverity.BLOCK,
                    description="Format a filesystem",
                    device_types=("linux",),
                ),
            ),
        )

        result = _await(
            callback(
                decision=decision,
                device="webhost-01",
                command="rm -rf /",
            )
        )
        assert result is True

        rendered = buf.getvalue()
        # Anchor the assertions on the substantive content the operator
        # needs (device, command, both rule names, both severities).
        # Don't assert on colour codes or exact whitespace — those are
        # incidental to Rich's renderer and would make the test brittle.
        assert "webhost-01" in rendered
        assert "rm -rf /" in rendered
        assert "rm-rf-root" in rendered
        assert "format-disk" in rendered
        assert "confirm" in rendered
        assert "block" in rendered

    def test_prompt_default_is_no(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # If the operator hits Enter without typing, the prompt must
        # default to *no* (cancel). Verify by capturing the kwargs
        # passed to Confirm.ask.
        captured: dict[str, object] = {}

        def fake_ask(*args: object, **kwargs: object) -> bool:
            captured.update(kwargs)
            return False

        monkeypatch.setattr("terminalhack.cli.guardrails.Confirm.ask", fake_ask)

        console = Console(file=io.StringIO(), force_terminal=False, width=120)
        callback = _make_rich_prompt(console)
        result = _await(
            callback(
                decision=_make_decision(),
                device="r1",
                command="rm -rf /",
            )
        )
        assert result is False
        assert captured.get("default") is False


# ---------------------------------------------------------------------------
# collect_guardrail_kwargs / _split_csv_names
# ---------------------------------------------------------------------------


class TestCollect:
    """The flag-collation helper handles three Typer quirks; verify each."""

    def test_none_lists_become_empty_tuples(self) -> None:
        kwargs = collect_guardrail_kwargs(
            guardrails=True,
            guardrails_file=None,
            allow_guardrail=None,
            yes=False,
        )
        assert kwargs == {
            "enabled": True,
            "extension_paths": (),
            "bypass": (),
            "auto_confirm": False,
        }

    def test_csv_split_in_allow_guardrail(self) -> None:
        kwargs = collect_guardrail_kwargs(
            guardrails=True,
            guardrails_file=None,
            allow_guardrail=["rule-a,rule-b", "rule-c"],
            yes=False,
        )
        assert kwargs["bypass"] == ("rule-a", "rule-b", "rule-c")

    def test_csv_split_dedupes(self) -> None:
        # Stable order, no duplicates — important because the registry
        # validation reports unknown names and we don't want
        # ``['rule-a', 'rule-a']`` in the error message.
        result = _split_csv_names(["rule-a,rule-b", "rule-a"])
        assert result == ("rule-a", "rule-b")

    def test_csv_split_strips_whitespace(self) -> None:
        result = _split_csv_names(["  rule-a , rule-b  "])
        assert result == ("rule-a", "rule-b")

    def test_csv_split_drops_empty_segments(self) -> None:
        # A trailing comma or double comma shouldn't introduce an
        # empty-string "rule name" that would later fail registry
        # validation with a confusing message.
        result = _split_csv_names(["rule-a,,rule-b,"])
        assert result == ("rule-a", "rule-b")


# ---------------------------------------------------------------------------
# Test utilities
# ---------------------------------------------------------------------------


def _await(awaitable: object) -> object:
    """Drive a coroutine to completion in a sync test.

    The callbacks under test are async by protocol; we use a tiny event
    loop helper so the tests themselves can stay synchronous and easy
    to read. (Marking every test ``async`` would force every helper
    function to be async too, which is more ceremony than this layer
    deserves.)
    """
    import asyncio
    import inspect

    if inspect.isawaitable(awaitable):
        return asyncio.run(awaitable)  # type: ignore[arg-type]
    return awaitable
