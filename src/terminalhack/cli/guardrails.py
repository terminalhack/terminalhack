"""CLI plumbing for the guardrail subsystem.

This module is the bridge between Typer flags and
:class:`terminalhack.guardrails.policy.GuardrailPolicy`. It is deliberately
thin: the heavy lifting (regex evaluation, severity aggregation, callback
escalation rules) lives in the guardrails package, and the playbook engine
already knows how to consume a policy. All this module does is turn six
boolean/list CLI flags into one ``GuardrailPolicy | None``.

It lives in ``cli/`` rather than ``guardrails/`` for two reasons:

1. Keeping :mod:`terminalhack.guardrails` free of Typer/Rich imports keeps
   the core decision logic embeddable from the TUI, programmatic SDK, or
   tests without dragging in the CLI dependency surface.
2. The "TTY → Rich prompt, no TTY → safe-block" policy is a CLI-runtime
   concern, not a property of the guardrail rules themselves.

CLI Flag Surface
----------------

Two flag groups are exposed via :func:`add_guardrail_options` (which returns
typed parameter values for each subcommand to forward to
:func:`build_guardrail_policy`):

* ``--guardrails / --no-guardrails`` — master kill switch (default ON).
* ``--guardrails-file PATH`` — load extension YAML; repeatable.
* ``--allow-guardrail NAME`` — bypass a single rule by name; repeatable.
  Validated against the loaded registry up front so typos surface as a
  CLI usage error, not a silent no-op.
* ``--yes / -y`` — auto-confirm every CONFIRM match (use for unattended
  runs; the per-rule audit trail is preserved either way).

Confirmation Strategy
---------------------

* ``--yes``: always-true callback. Confirm matches pass, audit trail still
  records the prompt-that-wasn't.
* Interactive TTY (stdin & stderr both ttys): Rich :class:`Confirm` prompt
  per command, defaulting to *no*. The prompt shows the command, every
  matching rule (name + severity + description), and the device name so
  the operator can make an informed call.
* Non-interactive (no TTY): callback is ``None``. The policy then escalates
  CONFIRM → BLOCK with a clear ``"no confirm callback configured"``
  reason. This makes piped/CI runs safe by default — they can't proceed
  past a confirm rule without explicit ``--yes``.

The TTY check uses :data:`sys.stderr` rather than :data:`sys.stdout` because
the CLI's primary output (live renderer, JSON sinks) often goes to stdout
through a pipe; stderr is the natural channel for interactive UI.
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.prompt import Confirm

from terminalhack.errors import GuardrailError
from terminalhack.guardrails.builtins import builtin_registry
from terminalhack.guardrails.loader import load_guardrails_from_path
from terminalhack.guardrails.models import GuardrailDecision
from terminalhack.guardrails.policy import (
    ConfirmCallback,
    GuardrailPolicy,
    GuardrailRegistry,
)


def load_guardrail_registry(
    extension_paths: Iterable[Path] = (),
) -> GuardrailRegistry:
    """Build a :class:`GuardrailRegistry` from the built-ins + extension files.

    Used by both :func:`build_guardrail_policy` (the playbook engine path)
    and the ``terminalhack web`` subcommand (which only needs the catalogue,
    not a full policy with bypass list and confirmation callback).

    Each extension file is loaded in order; the resulting :class:`Guardrail`
    rules are layered on top of the built-ins via
    :meth:`GuardrailRegistry.extend`. Name collisions abort the load with a
    Typer exit (code 2 — CLI usage error) so the operator sees a clear
    "this file is the duplicate" message instead of a silent override of
    a safety rule.

    Parameters
    ----------
    extension_paths
        Paths to YAML files containing additional :class:`Guardrail` rules.
        ``()`` (the default) returns the bare built-in registry.

    Raises
    ------
    typer.Exit
        On missing/invalid YAML or name collisions. Exit code 2 mirrors
        the rest of the CLI usage-error convention.
    """
    registry = builtin_registry()
    for ext_path in extension_paths:
        try:
            extras = load_guardrails_from_path(ext_path)
        except GuardrailError as exc:
            typer.echo(f"error loading guardrails {ext_path}: {exc}", err=True)
            raise typer.Exit(code=2) from exc
        try:
            registry = registry.extend(extras)
        except ValueError as exc:
            # Name collision — surface the offending file so the user
            # knows which extension introduced the duplicate. We don't
            # auto-resolve (last-wins, etc.) because silent overrides
            # of safety rules is exactly the failure mode guardrails
            # are meant to prevent.
            typer.echo(
                f"guardrail collision in {ext_path}: {exc}",
                err=True,
            )
            raise typer.Exit(code=2) from exc
    return registry


def build_guardrail_policy(
    *,
    enabled: bool,
    extension_paths: Iterable[Path] = (),
    bypass: Iterable[str] = (),
    auto_confirm: bool = False,
    interactive: bool | None = None,
    console: Console | None = None,
) -> GuardrailPolicy | None:
    """Build a :class:`GuardrailPolicy` from CLI flags.

    Parameters
    ----------
    enabled
        ``False`` returns ``None`` (the engine treats that as "no guardrails
        wired"); ``True`` constructs a real policy.
    extension_paths
        YAML files containing additional :class:`Guardrail` rules. Loaded in
        order; collisions with built-ins or earlier files raise.
    bypass
        Rule names to silently ignore for this run (typically supplied via
        ``--allow-guardrail``). Validated against the merged registry — typos
        produce a usage error before any SSH session is opened.
    auto_confirm
        ``True`` installs an always-true callback, equivalent to the operator
        answering "yes" to every prompt.
    interactive
        Optional override for TTY detection. ``None`` means auto-detect from
        ``sys.stdin`` / ``sys.stderr``; pass a bool only from tests.
    console
        Optional Rich console to render prompts on; defaults to a fresh
        ``Console(stderr=True)``. Tests can pass an in-memory console here
        to capture output deterministically.

    Returns
    -------
    GuardrailPolicy | None
        ``None`` only when ``enabled`` is False.

    Raises
    ------
    typer.Exit
        On missing/invalid extension files, name collisions, or unknown
        bypass names. We exit code 2 (CLI usage error) so wrappers can
        distinguish from runtime failures (exit 1).
    """
    if not enabled:
        return None

    registry = load_guardrail_registry(extension_paths)

    # Validate --allow-guardrail names against the merged registry. Doing
    # this up front means typos fail fast with a helpful "did you mean
    # one of: …" listing, instead of silently waving through the rule
    # the user *thought* they were bypassing.
    bypass_tuple = tuple(bypass)
    if bypass_tuple:
        known = set(registry.names)
        unknown = sorted(name for name in bypass_tuple if name not in known)
        if unknown:
            typer.echo(
                f"unknown guardrail name(s) in --allow-guardrail: {unknown}",
                err=True,
            )
            typer.echo(
                f"available rules: {sorted(known)}",
                err=True,
            )
            raise typer.Exit(code=2)
    bypass_set = frozenset(bypass_tuple)

    callback = _select_confirm_callback(
        auto_confirm=auto_confirm,
        interactive=interactive,
        console=console,
    )

    return GuardrailPolicy.from_registry(
        registry,
        bypass=bypass_set,
        confirm=callback,
    )


# ---------------------------------------------------------------------------
# Confirm callback selection
# ---------------------------------------------------------------------------


def _select_confirm_callback(
    *,
    auto_confirm: bool,
    interactive: bool | None,
    console: Console | None,
) -> ConfirmCallback | None:
    """Pick the callback that matches the current CLI runtime.

    The three branches map directly to operator intent:

    * ``--yes``: "I've read the rules and I want them waved through" →
      :func:`_always_yes`.
    * Interactive TTY: "I'll review each prompt" → :func:`_make_rich_prompt`.
    * Pipe / CI / non-TTY: "If a CONFIRM fires, abort" → ``None`` (which
      :class:`GuardrailPolicy` escalates to BLOCK).
    """
    if auto_confirm:
        return _always_yes

    if interactive is None:
        # Both stdin (for input) and stderr (for the prompt rendering)
        # need to be ttys for an interactive prompt to work. If output
        # is being captured (e.g. piped through `tee`) the prompt would
        # be invisible, so we conservatively treat that as non-interactive
        # and fall through to safe-block.
        interactive = sys.stdin.isatty() and sys.stderr.isatty()

    if not interactive:
        return None

    return _make_rich_prompt(console or Console(stderr=True))


async def _always_yes(
    *,
    decision: GuardrailDecision,
    device: str,
    command: str,
) -> bool:
    """``--yes`` callback: always proceed.

    Async to match the engine's invocation contract; the body is a
    one-liner so the overhead is negligible compared to the SSH round
    trip that follows.
    """
    return True


def _make_rich_prompt(console: Console) -> ConfirmCallback:
    """Build a Rich-powered ``ConfirmCallback`` bound to ``console``.

    The returned callback is async (the protocol signature requires it)
    but defers the synchronous :class:`rich.prompt.Confirm` to a worker
    thread so it doesn't block the asyncio event loop while waiting on
    stdin. This keeps concurrent device executions responsive — other
    devices' output continues to stream into their renderers while one
    device is paused at a confirm prompt.
    """

    async def prompt(
        *,
        decision: GuardrailDecision,
        device: str,
        command: str,
    ) -> bool:
        # Render the context block. We deliberately go through the Rich
        # console (not ``typer.echo``) so colour, padding, and prompt
        # rendering are visually consistent with each other.
        console.print()  # blank line above the block for readability
        console.print(
            f"[bold yellow]guardrail:[/bold yellow] device "
            f"[bold cyan]{device}[/bold cyan] is about to run:"
        )
        console.print(f"  [white]$[/white] [bold]{command}[/bold]")
        for match in decision.matches:
            rule = match.guardrail
            sev = rule.severity.value
            sev_style = "red" if sev == "block" else "yellow"
            console.print(
                f"  [{sev_style}]· {rule.name}[/{sev_style}] "
                f"([{sev_style}]{sev}[/{sev_style}]): "
                f"{rule.description}"
            )

        # Default=False so an accidental Enter-press cancels rather than
        # proceeds. This is the universal convention for destructive-
        # action prompts.
        return await asyncio.to_thread(
            Confirm.ask,
            "[bold]proceed?[/bold]",
            default=False,
            console=console,
        )

    return prompt


# ---------------------------------------------------------------------------
# Typer parameter collation
# ---------------------------------------------------------------------------


def collect_guardrail_kwargs(
    *,
    guardrails: bool,
    guardrails_file: list[Path] | None,
    allow_guardrail: list[str] | None,
    yes: bool,
) -> dict[str, Any]:
    """Translate raw Typer values into :func:`build_guardrail_policy` kwargs.

    Subcommands that expose the guardrail flags can call this to keep
    their bodies focused on the per-subcommand logic. The translation
    handles three Typer quirks at once:

    * ``--no-guardrails`` is a single bool, but the helper takes
      ``enabled=`` for explicitness.
    * Repeatable Typer options come in as ``None`` when never passed;
      we normalise to ``()``.
    * ``--allow-guardrail`` is split on commas so a single
      ``--allow-guardrail rule-a,rule-b`` is equivalent to two separate
      flags. This mirrors how ``--tags`` already behaves in the rest
      of the CLI.
    """
    return {
        "enabled": guardrails,
        "extension_paths": tuple(guardrails_file or ()),
        "bypass": _split_csv_names(allow_guardrail),
        "auto_confirm": yes,
    }


def _split_csv_names(values: list[str] | None) -> tuple[str, ...]:
    """Flatten repeatable + comma-separated rule-name arguments.

    Mirrors the ``--tags`` / ``--skip-tags`` handling in ``main.py``;
    we duplicate it here rather than importing it to avoid a cyclic
    dependency between the two CLI modules.
    """
    out: list[str] = []
    for raw in values or ():
        for part in raw.split(","):
            name = part.strip()
            if name:
                out.append(name)
    # Stable de-duplication: ``--allow-guardrail rule,rule`` shouldn't
    # cause a frozenset surprise downstream — the bypass set is a set
    # anyway, but we want validation errors against the registry to
    # report each name exactly once.
    seen: set[str] = set()
    deduped: list[str] = []
    for name in out:
        if name not in seen:
            seen.add(name)
            deduped.append(name)
    return tuple(deduped)
