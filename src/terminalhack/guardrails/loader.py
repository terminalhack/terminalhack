"""YAML loader for user-supplied guardrail extensions.

Operators extend the built-in registry by writing a YAML file like::

    guardrails:
      - name: prod-config-replace
        description: "Replaces running-config wholesale"
        pattern: "^\\s*configure\\s+replace\\s+"
        device_types: ["cisco_ios", "cisco_nxos"]
        severity: confirm

      - name: linux-systemctl-isolate
        description: "Switches systemd target; can drop services"
        pattern: "^\\s*(sudo\\s+)?systemctl\\s+isolate\\b"
        device_types: ["linux"]
        severity: confirm

The loader is deliberately small. It:

1. Reads + parses the YAML.
2. Accepts either a list at the top level or a mapping with a
   ``guardrails:`` key (so the file can carry comments / metadata in
   the future without breaking).
3. Validates each entry through :class:`Guardrail` (which compiles the
   regex and applies field validators).
4. Wraps any :class:`pydantic.ValidationError` in
   :class:`GuardrailError` with a path-prefixed message — same shape
   the playbook loader uses, so error strings look familiar to
   operators who've already seen ``invalid playbook (foo.yml):``.

Anything more sophisticated (multi-document, includes, environment
variable interpolation) is intentionally out of scope. If users need
those, they can preprocess the YAML themselves; the loader's job is
solely to turn well-formed YAML into validated :class:`Guardrail`
instances with crisp errors when something is off.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from terminalhack.errors import GuardrailError
from terminalhack.guardrails.models import Guardrail

__all__ = [
    "load_guardrails_from_path",
    "load_guardrails_from_str",
]


def load_guardrails_from_path(path: str | Path) -> tuple[Guardrail, ...]:
    """Load and validate guardrails from a filesystem path.

    Returns an empty tuple if the file exists but contains zero rules
    (legitimate when the user wants the built-in registry only). Raises
    :class:`GuardrailError` for any I/O, parse, or validation failure.
    """
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise GuardrailError(f"guardrails file not found: {p}") from exc
    except OSError as exc:
        raise GuardrailError(f"cannot read guardrails file {p}: {exc}") from exc
    return load_guardrails_from_str(text, source=str(p))


def load_guardrails_from_str(
    text: str,
    *,
    source: str | None = None,
) -> tuple[Guardrail, ...]:
    """Load and validate guardrails from a YAML string.

    Returns a tuple in document order so the caller can preserve
    registration semantics when extending a registry.
    """
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        suffix = f" in {source}" if source else ""
        raise GuardrailError(f"invalid YAML{suffix}: {exc}") from exc

    if raw is None:
        # Empty file is fine -- the user explicitly opted out of any
        # extension rules. Returning () keeps the call site simple
        # (registry.extend(()) is a no-op).
        return ()

    entries = _coerce_to_entry_list(raw, source=source)
    rules: list[Guardrail] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise GuardrailError(
                _prefix(source) + f"guardrails.{idx}: must be a mapping "
                f"(got {type(entry).__name__})"
            )
        try:
            rules.append(Guardrail.model_validate(entry))
        except ValidationError as exc:
            raise GuardrailError(
                _format_validation_error(exc, source=source, base_index=idx)
            ) from exc
    return tuple(rules)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _coerce_to_entry_list(raw: Any, *, source: str | None) -> list[Any]:
    """Accept both ``[...]`` and ``{guardrails: [...]}`` top-level shapes.

    The wrapped form is preferred for forward compatibility (room to
    add ``version:``, ``defaults:``, etc.) and matches the playbook
    file shape. The bare-list form is supported for the common
    "I just want to add three rules" case.
    """
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        if "guardrails" not in raw:
            raise GuardrailError(
                _prefix(source) + "expected a top-level list or a mapping with a "
                "'guardrails:' key"
            )
        wrapped = raw["guardrails"]
        if not isinstance(wrapped, list):
            raise GuardrailError(
                _prefix(source) + "'guardrails' must be a list "
                f"(got {type(wrapped).__name__})"
            )
        return wrapped
    raise GuardrailError(
        _prefix(source)
        + f"top-level YAML must be a list or mapping (got {type(raw).__name__})"
    )


def _format_validation_error(
    exc: ValidationError,
    *,
    source: str | None,
    base_index: int,
) -> str:
    """Mirror the playbook loader's error format for consistency."""
    src = f" ({source})" if source else ""
    lines = [f"invalid guardrail at index {base_index}{src}:"]
    for err in exc.errors():
        loc_parts = [str(part) for part in err.get("loc", ())]
        loc = ".".join(loc_parts) if loc_parts else "<root>"
        msg = err.get("msg", "")
        if msg.startswith("Value error, "):
            msg = msg[len("Value error, ") :]
        lines.append(f"  - {loc}: {msg}")
    return "\n".join(lines)


def _prefix(source: str | None) -> str:
    """Produce ``"in foo.yml: "`` when source is known, else ``""``."""
    return f"in {source}: " if source else ""
