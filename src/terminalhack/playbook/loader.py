"""YAML loader for playbooks.

The loader is intentionally thin: it reads YAML, performs a small amount of
ergonomic normalization (most notably allowing bare strings as steps), then
hands the mapping to :class:`PlaybookModel` for validation. Any
:class:`pydantic.ValidationError` is rewrapped as a :class:`PlaybookError`
with a path-prefixed message so the user can locate the offending field.

Locating *line numbers* is intentionally out of scope for v1 — the path
notation (``steps.2.command``) is precise enough to find the problem in any
reasonably sized playbook, and avoids pulling in ``ruamel.yaml`` purely for
diagnostics.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from terminalhack.errors import PlaybookError

from .models import PlaybookModel

__all__ = [
    "load_playbook_from_path",
    "load_playbook_from_str",
]


def load_playbook_from_path(path: str | Path) -> PlaybookModel:
    """Load and validate a playbook from a filesystem path."""

    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise PlaybookError(f"playbook not found: {p}") from exc
    except OSError as exc:
        raise PlaybookError(f"cannot read playbook {p}: {exc}") from exc
    return load_playbook_from_str(text, source=str(p))


def load_playbook_from_str(text: str, *, source: str | None = None) -> PlaybookModel:
    """Load and validate a playbook from a YAML string."""

    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        suffix = f" in {source}" if source else ""
        raise PlaybookError(f"invalid YAML{suffix}: {exc}") from exc

    if raw is None:
        suffix = f" ({source})" if source else ""
        raise PlaybookError(f"playbook is empty{suffix}")

    if not isinstance(raw, dict):
        suffix = f" in {source}" if source else ""
        raise PlaybookError(
            f"playbook must be a mapping at the top level{suffix} "
            f"(got {type(raw).__name__})"
        )

    normalized = _normalize_playbook(raw)

    try:
        return PlaybookModel.model_validate(normalized)
    except ValidationError as exc:
        raise PlaybookError(_format_validation_error(exc, source)) from exc


def _normalize_playbook(raw: dict[str, Any]) -> dict[str, Any]:
    out = dict(raw)
    steps = out.get("steps")
    if isinstance(steps, list):
        out["steps"] = [_normalize_step(item, idx) for idx, item in enumerate(steps)]
    handlers = out.get("handlers")
    if isinstance(handlers, list):
        out["handlers"] = [
            _normalize_handler(item, idx) for idx, item in enumerate(handlers)
        ]
    return out


def _normalize_step(raw: Any, idx: int) -> dict[str, Any]:
    """Coerce shorthand step definitions to the canonical mapping form.

    A bare string ``"show version"`` is treated as
    ``{"name": "show version", "command": "show version"}``.
    """

    if isinstance(raw, str):
        command = raw.strip()
        if not command:
            raise PlaybookError(f"steps.{idx}: empty string is not a valid step")
        return {"name": command, "command": command}
    if not isinstance(raw, dict):
        raise PlaybookError(
            f"steps.{idx}: must be a mapping or a string (got {type(raw).__name__})"
        )
    return raw


def _normalize_handler(raw: Any, idx: int) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise PlaybookError(
            f"handlers.{idx}: must be a mapping (got {type(raw).__name__})"
        )
    return raw


def _format_validation_error(exc: ValidationError, source: str | None) -> str:
    """Produce a multi-line summary of a Pydantic validation failure."""

    src = f" ({source})" if source else ""
    lines = [f"invalid playbook{src}:"]
    for err in exc.errors():
        loc = ".".join(str(part) for part in err["loc"]) if err["loc"] else "<root>"
        msg = err["msg"]
        # Pydantic prefixes some messages with "Value error, " for custom
        # validators; trim that for readability.
        if msg.startswith("Value error, "):
            msg = msg[len("Value error, ") :]
        lines.append(f"  - {loc}: {msg}")
    return "\n".join(lines)
