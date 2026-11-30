"""Sandboxed Jinja2 environment for playbook templating.

Why sandboxed
-------------

Playbook templates render strings that become *commands sent to live network
gear*. We therefore guard against two failure modes:

1. **Accidental footguns.** A typo such as ``{{ iface }}`` instead of
   ``{{ interface }}`` could silently render to an empty string and ship a
   broken command to the device. We use :class:`jinja2.StrictUndefined` so
   undefined references raise immediately, with a clear error pointing at the
   offending name.

2. **Hostile or malformed playbooks.** A YAML file checked into a shared repo
   should not be able to call arbitrary Python (e.g. via ``__class__`` walks).
   Jinja's :class:`jinja2.sandbox.SandboxedEnvironment` blocks attribute
   access to dunder names and forbids unsafe operators. This is the same
   environment Ansible uses for its templates.

Public surface
--------------

The module exposes exactly two things:

* :func:`make_environment` - factory for the project-wide Jinja env, with
  the network-oriented filters wired in. Tests can call it standalone.
* :func:`render_string` - one-shot helper that renders a template and wraps
  Jinja errors in :class:`~terminalhack.errors.PlaybookError` for a uniform
  error surface.

Custom filters
--------------

These are intentionally minimal - we add them only because they show up in
real-world network playbooks and are awkward without:

* ``lines``        - split text into a list of lines, ignoring trailing
  newline. Useful for ``output.text | lines | length``.
* ``match`` /
  ``search``       - regex search. ``output.text | match('% Invalid')``
  returns truthy if the pattern matches anywhere. ``search`` is provided
  as an Ansible-friendly alias.
* ``regex_replace``- substitute a regex pattern in text.
* ``to_int``       - safely coerce a value to ``int`` with an optional
  default, e.g. ``ifaces.lines | first | to_int(0)``.
"""

from __future__ import annotations

import re
from typing import Any

from jinja2 import StrictUndefined, TemplateError
from jinja2.sandbox import SandboxedEnvironment

from terminalhack.errors import PlaybookError

__all__ = ["make_environment", "render_string"]

# ---------------------------------------------------------------------------
# Custom filters
# ---------------------------------------------------------------------------


def _filter_lines(value: Any) -> list[str]:
    """Return ``value`` split on newlines, with the trailing empty line dropped.

    Mirrors ``str.splitlines()`` rather than ``str.split('\\n')`` so that a
    typical command output ending with ``\\n`` does not yield a phantom empty
    last entry. ``None`` and missing values become an empty list.
    """
    if value is None:
        return []
    text = str(value)
    return text.splitlines()


def _compile(pattern: str) -> re.Pattern[str]:
    """Cache-free compile that surfaces regex errors as PlaybookError.

    We deliberately don't @lru_cache here - playbook regex inputs are
    typically literals from YAML, so any caching gain is rounding noise next
    to actual SSH I/O, and not caching keeps the sandbox state-free per call.
    """
    try:
        return re.compile(pattern, re.MULTILINE)
    except re.error as exc:
        raise PlaybookError(f"invalid regex {pattern!r}: {exc}") from exc


def _filter_match(value: Any, pattern: str) -> bool:
    """Return True if ``pattern`` is found anywhere in ``value``.

    Implemented as ``re.search`` (not ``re.match``) because users almost
    always want substring semantics - ``output.text | match('Failed')``
    should work whether or not the line starts with 'Failed'. The name
    follows the Ansible filter convention.
    """
    if value is None:
        return False
    return bool(_compile(pattern).search(str(value)))


def _filter_regex_replace(value: Any, pattern: str, replacement: str = "") -> str:
    if value is None:
        return ""
    return _compile(pattern).sub(replacement, str(value))


def _filter_to_int(value: Any, default: int | None = None) -> int:
    """Coerce ``value`` to int. Falls back to ``default`` if conversion fails.

    Without ``default`` (the typical case), an unparseable value raises
    :class:`PlaybookError` so the user sees the bad value rather than a
    cryptic ``ValueError`` from deep in the template stack.
    """
    if value is None:
        if default is not None:
            return default
        raise PlaybookError("to_int: value is None and no default given")
    try:
        return int(str(value).strip())
    except ValueError as exc:
        if default is not None:
            return default
        raise PlaybookError(
            f"to_int: cannot convert {value!r} to int and no default given"
        ) from exc


# ---------------------------------------------------------------------------
# Environment factory
# ---------------------------------------------------------------------------


def make_environment() -> SandboxedEnvironment:
    """Build the project-wide Jinja2 environment used by the playbook engine.

    The returned environment is safe to share across threads and devices
    because templates are stateless and the environment itself is read-only
    once configured. Each render gets its own ``context`` dict, so per-device
    state never leaks.
    """
    env = SandboxedEnvironment(
        # StrictUndefined makes typos in variable names a hard error,
        # which is much better than shipping an empty-string command.
        undefined=StrictUndefined,
        # autoescape=False is the right default for shell/CLI commands;
        # HTML escaping would actively corrupt output.
        autoescape=False,
        # Auto-trim a leading newline after a tag, plus trim trailing
        # whitespace from blocks. This is mostly cosmetic for multi-line
        # commands but avoids surprising blank lines.
        trim_blocks=True,
        lstrip_blocks=True,
        # Keep templates from caching by name (we render strings, not files).
        cache_size=0,
    )
    env.filters["lines"] = _filter_lines
    env.filters["match"] = _filter_match
    env.filters["search"] = _filter_match  # Ansible-friendly alias.
    env.filters["regex_replace"] = _filter_regex_replace
    env.filters["to_int"] = _filter_to_int
    return env


def render_string(
    env: SandboxedEnvironment,
    template: str,
    context: dict[str, Any],
    *,
    where: str = "template",
) -> str:
    """Render ``template`` with ``context``, raising :class:`PlaybookError` on failure.

    Parameters
    ----------
    env:
        The project Jinja2 environment, typically created once per playbook
        run.
    template:
        The raw template string. May be a literal string with no template
        markers, in which case it is returned unchanged after a (cheap) parse.
    context:
        Variables in scope. Typically ``{device, vars, groups, playbook, ...
        registered captures}``.
    where:
        Short label used in the error message to identify which playbook
        location the template came from (e.g. ``"step 'check uptime' command"``).
    """
    try:
        compiled = env.from_string(template)
        return compiled.render(**context)
    except TemplateError as exc:
        # Bubble up as PlaybookError so engine and CLI render a single,
        # consistent error class no matter what went wrong (sandbox
        # rejection, undefined variable, syntax error, ...).
        raise PlaybookError(f"failed to render {where}: {exc}") from exc
