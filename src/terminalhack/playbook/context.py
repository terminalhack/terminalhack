"""Per-device context and captured-output objects for the playbook engine.

The engine runs each device in its own coroutine and gives that coroutine a
private :class:`DeviceContext`. The context is the mutable bag of variables
that Jinja2 sees when rendering ``when`` expressions and command templates.
It starts populated with inventory variables and grows as steps with
``register:`` capture their output.

Why a separate module
---------------------

* Keeps the engine focused on orchestration and the schema models focused on
  validation. The shape of "what a captured output looks like" is a
  user-facing API surface (people write ``result.text``, ``result.lines``,
  ``result.success``) and benefits from living in a small, dedicated file.
* Makes unit-testing trivial: you can build a CapturedOutput by hand without
  touching SSH or the engine at all.

Threading
---------

Each :class:`DeviceContext` is owned by a single device coroutine. It is
**not** shared across devices, so no locking is needed inside it. The engine
ensures isolation by constructing one context per device and never crossing
streams.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from terminalhack.inventory.models import Device, Inventory

__all__ = [
    "CapturedOutput",
    "DeviceContext",
    "build_initial_context",
    "make_synthetic_capture",
]


@dataclass(slots=True)
class CapturedOutput:
    """The result of a single playbook step on a single device.

    This is what the user gets back when they reference ``register``ed
    output from a later step. The attribute names mirror Ansible's
    convention so users coming from there feel at home.

    All fields are populated even when the step failed - ``success`` /
    ``failed`` is what callers check, not the presence of data. ``stdout``
    and ``stderr`` reflect what actually streamed back from the device,
    which is often partial (and useful!) when a step times out.
    """

    command: str
    """Rendered command that was actually sent to the device."""

    step: str
    """Human-friendly step label (mirrors :attr:`StepModel.step_label`)."""

    stdout: str = ""
    """Full standard-output text concatenated from the streamed chunks."""

    stderr: str = ""
    """Standard-error text. Empty for the common Linux/network-CLI case."""

    success: bool = True
    """True iff the step finished without exception, timeout, or non-zero exit."""

    duration_seconds: float = 0.0
    """Wall-clock time spent executing the command."""

    failure_reason: str | None = None
    """Short human-readable reason when ``success`` is False; otherwise ``None``."""

    # Cached on first access via :meth:`lines` / :attr:`text`. Not exposed
    # via the public API; users go through the property.
    _lines_cache: list[str] | None = field(default=None, repr=False)

    # ------------------------------------------------------------------ properties

    @property
    def text(self) -> str:
        """Alias for :attr:`stdout`. Matches Ansible's most common usage."""
        return self.stdout

    @property
    def failed(self) -> bool:
        """Inverse of :attr:`success`. Provided for ``when: foo.failed``."""
        return not self.success

    @property
    def lines(self) -> list[str]:
        """Stdout split on newlines (no trailing empty entry).

        Cached so ``{{ output.lines | length }}`` followed by
        ``{{ output.lines | first }}`` doesn't re-split the buffer.
        """
        if self._lines_cache is None:
            # splitlines drops a trailing newline cleanly, which is what
            # users almost always want when iterating CLI output.
            self._lines_cache = self.stdout.splitlines()
        return self._lines_cache

    # ------------------------------------------------------------------ helpers

    def append_stdout(self, chunk: str) -> None:
        """Add streamed output to ``stdout`` and invalidate the line cache."""
        if not chunk:
            return
        self.stdout += chunk
        self._lines_cache = None

    def append_stderr(self, chunk: str) -> None:
        if not chunk:
            return
        self.stderr += chunk

    def mark_failed(self, reason: str) -> None:
        """Mark the capture as failed and record a short reason."""
        self.success = False
        self.failure_reason = reason


class DeviceContext:
    """Per-device variable scope visible to Jinja2 templates.

    The context exposes a stable set of well-known keys
    (``device``, ``vars``, ``groups``, ``playbook``) plus any captures bound
    via ``register:``. Users can therefore write template expressions like::

        {% if uptime.text | match('day, [3-9]') %}
        clear logging
        {% endif %}

    where ``uptime`` was registered by an earlier ``show uptime`` step.

    The context is mutable: :meth:`bind` adds new entries as steps complete.
    There is no removal API - playbooks are short-lived enough that letting
    captures accumulate is simpler and matches user expectations.
    """

    # Reserved keys that captures cannot overwrite. Mirrors the validator in
    # StepModel so this is a defence in depth, not the primary check.
    _RESERVED: tuple[str, ...] = ("device", "vars", "groups", "playbook")

    def __init__(
        self,
        *,
        device: Device,
        device_vars: dict[str, Any],
        groups: dict[str, dict[str, Any]],
        playbook_meta: dict[str, Any],
    ) -> None:
        # Public field exposed through ``vars`` lookup. We hold a reference
        # rather than copying because device_vars is already device-private
        # (built freshly by the engine for each device).
        self._device = device
        self._vars = device_vars
        self._groups = groups
        self._playbook_meta = playbook_meta
        # Captures are stored separately so a stray attribute access on the
        # context object doesn't accidentally hit a reserved key.
        self._captures: dict[str, CapturedOutput] = {}

    # ------------------------------------------------------------------ binding

    def bind(self, name: str, value: CapturedOutput) -> None:
        """Bind ``name`` to ``value`` in the context.

        Reserved keys raise :class:`ValueError`. Callers should never hit
        this in practice because :class:`StepModel` already rejects them at
        load time, but we keep the guard for direct API users.
        """
        if name in self._RESERVED:
            raise ValueError(f"cannot bind reserved context key {name!r}")
        self._captures[name] = value

    def get_capture(self, name: str) -> CapturedOutput | None:
        """Return the capture registered under ``name``, if any."""
        return self._captures.get(name)

    # ------------------------------------------------------------------ rendering

    def as_jinja_dict(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        """Return a fresh dict suitable for ``env.render(**ctx)``.

        We build a new dict on every call because Jinja may add temporary
        loop variables and we don't want those leaking back into ``self``.
        ``extra`` is an optional last-write-wins overlay, used by the
        engine to inject step-local variables (e.g. handler context).
        """
        d: dict[str, Any] = {
            "device": self._device,
            "vars": self._vars,
            "groups": self._groups,
            "playbook": self._playbook_meta,
            **self._captures,
        }
        if extra:
            d.update(extra)
        return d


# ---------------------------------------------------------------------------
# Factories
# ---------------------------------------------------------------------------


def build_initial_context(
    *,
    device: Device,
    inventory: Inventory,
    playbook_vars: dict[str, Any],
    playbook_meta: dict[str, Any],
    extra_vars: dict[str, Any] | None = None,
) -> DeviceContext:
    """Build the per-device context used at the start of a playbook run.

    The variable layering (later wins) is deliberately simple and predictable:

        1. Inventory ``defaults.vars``? - not currently a concept; reserved.
        2. Group vars (in declared order, so later groups override earlier).
        3. Device-specific ``vars``.
        4. Playbook ``vars`` (after Jinja rendering by the engine).
        5. CLI ``--var`` overrides.

    This matches Ansible's "more specific wins" ordering, which is what
    users coming from that ecosystem expect.
    """
    merged_vars: dict[str, Any] = {}

    # Group vars: walk all groups the device belongs to. We iterate the
    # tuple in inventory order so the user can predict precedence by reading
    # their YAML top to bottom.
    groups_by_name: dict[str, dict[str, Any]] = {}
    for group in inventory.groups:
        groups_by_name[group.name] = dict(group.vars)
        if any(d.name == device.name for d in group.devices):
            merged_vars.update(group.vars)

    # Device-level vars override group-level vars.
    merged_vars.update(device.vars)
    # Playbook-level vars override device-level vars (the playbook author
    # intentionally set them, so they win).
    merged_vars.update(playbook_vars)
    # CLI --var overrides win over everything (they were explicit "for this
    # one run" decisions).
    if extra_vars:
        merged_vars.update(extra_vars)

    # Build a snapshot of the playbook metadata. We never expose mutable
    # internals; the user only needs the stable, read-only keys.
    meta_snapshot = dict(playbook_meta)

    return DeviceContext(
        device=device,
        device_vars=merged_vars,
        groups=groups_by_name,
        playbook_meta=meta_snapshot,
    )


def make_synthetic_capture(
    *,
    command: str,
    step: str,
    duration_seconds: float = 0.0,
) -> CapturedOutput:
    """Build a fake :class:`CapturedOutput` for ``--dry-run`` mode.

    The returned object is marked successful (so ``when:`` clauses that
    check ``foo.success`` continue to evaluate truthfully), with empty
    stdout/stderr and a small synthetic duration. Subsequent steps that
    inspect ``foo.text`` will see an empty string, which is the safest
    default for a dry run - it forces ``when`` clauses to be conservative.
    """
    return CapturedOutput(
        command=command,
        step=step,
        stdout="",
        stderr="",
        success=True,
        duration_seconds=duration_seconds,
    )
