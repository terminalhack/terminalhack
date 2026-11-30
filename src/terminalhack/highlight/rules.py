"""Regex-based highlight rules for streamed command output.

A highlight rule pairs a compiled regular expression with a Rich style
string and a short label. Rule sets are applied per *line* by renderers
(CLI Live view and TUI device panes) so noisy streams immediately reveal
problems (red), warnings (yellow), or success markers (green) without the
operator having to read every line.

Design choices
--------------

* Rules are evaluated in *priority order* (highest first); the first match
  wins. This avoids surprising overlapping matches (e.g. "warning" inside
  an error line).
* Patterns are compiled at construction time so we never re-compile in the
  hot path. Compilation errors raise :class:`TerminalhackError` so
  malformed user-supplied YAML fails fast at load time.
* The rule set is *immutable* once constructed - workers can share a
  single instance across threads/coroutines without locking.
* No ANSI emission here: rules return a Rich style string (e.g.
  ``"red bold"``); the renderer is responsible for translating that into
  whatever its display layer supports.

YAML schema (loaded by :func:`load_rules_from_file`)::

    rules:
      - name: error
        pattern: '(?i)\\b(error|fatal|denied)\\b'
        style: red bold
        label: ERROR
        priority: 100

      - name: warning
        pattern: '(?i)\\b(warn|warning|deprecated)\\b'
        style: yellow
        label: WARN
        priority: 50

Unknown top-level keys and unknown rule fields are rejected.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from terminalhack.errors import TerminalhackError

# Hard cap on user-supplied highlight YAML to bound parse work.
_MAX_YAML_BYTES = 1 * 1024 * 1024  # 1 MiB
# Cap individual regex length to deter pathological patterns. Real rules
# rarely exceed 200 chars.
_MAX_PATTERN_CHARS = 2048
# Hard cap on number of rules to keep per-line evaluation O(n) bounded.
_MAX_RULES = 1024


@dataclass(slots=True, frozen=True)
class HighlightRule:
    """A single regex -> style mapping.

    Attributes:
      name:     stable identifier for diagnostics and tests.
      pattern:  compiled regex; matched against single output lines.
      style:    Rich style string (e.g. ``"red bold"``, ``"on yellow"``).
      label:    short tag (<= 8 chars by convention) for renderers that
                want to prefix matched lines (CLI uses it sparingly).
      priority: higher matches first; ties broken by declaration order.
    """

    name: str
    pattern: re.Pattern[str]
    style: str
    label: str = ""
    priority: int = 0


@dataclass(slots=True, frozen=True)
class HighlightMatch:
    """Result of matching a single line against a rule set."""

    rule: HighlightRule
    span: tuple[int, int]


@dataclass(slots=True, frozen=True)
class HighlightRuleSet:
    """Immutable, ordered set of :class:`HighlightRule`s."""

    # Sorted by descending priority. We keep the post-sort order to make
    # iteration cache-friendly and avoid repeated sorts.
    rules: tuple[HighlightRule, ...] = field(default_factory=tuple)

    def __iter__(self) -> Iterator[HighlightRule]:
        return iter(self.rules)

    def __len__(self) -> int:
        return len(self.rules)

    @classmethod
    def from_rules(cls, rules: Iterable[HighlightRule]) -> HighlightRuleSet:
        """Construct a rule set, sorting by descending priority."""
        materialised = list(rules)
        if len(materialised) > _MAX_RULES:
            raise TerminalhackError(
                f"too many highlight rules: {len(materialised)} > {_MAX_RULES}"
            )
        # Stable sort preserves declaration order on ties.
        ordered = sorted(materialised, key=lambda r: -r.priority)
        return cls(rules=tuple(ordered))

    def match(self, line: str) -> HighlightMatch | None:
        """Return the first matching rule for ``line``, or ``None``.

        ``line`` should be a single line without the trailing newline.
        Empty lines never match (an explicit short-circuit).
        """
        if not line:
            return None
        for rule in self.rules:
            m = rule.pattern.search(line)
            if m is not None:
                return HighlightMatch(rule=rule, span=m.span())
        return None

    def style_for(self, line: str) -> str | None:
        """Convenience helper used by renderers; returns the style or ``None``."""
        m = self.match(line)
        return m.rule.style if m is not None else None


# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

# These defaults aim to be useful out-of-the-box for both Linux servers
# and Cisco-style network gear. They are intentionally conservative: we
# match clear lexical signals, not every line that *could* be relevant.
_DEFAULT_RULES: Sequence[HighlightRule] = (
    HighlightRule(
        name="cisco_invalid",
        pattern=re.compile(r"^%\s*(Invalid input|Incomplete command|Ambiguous command)"),
        style="red bold",
        label="ERR",
        priority=120,
    ),
    HighlightRule(
        name="cisco_authorization_failed",
        pattern=re.compile(r"(?i)authorization failed|access denied|permission denied"),
        style="red bold",
        label="DENY",
        priority=115,
    ),
    HighlightRule(
        name="error",
        pattern=re.compile(
            r"(?i)(?<![A-Za-z])"
            r"(error|err|failed|failure|fatal|exception|panic|refused|unreachable|not\s+responding)"
            r"(?![A-Za-z])"
        ),
        style="red bold",
        label="ERR",
        priority=100,
    ),
    HighlightRule(
        name="timeout",
        pattern=re.compile(r"(?i)\b(time\s*out|timed\s*out|deadline\s*exceeded)\b"),
        style="red",
        label="TIME",
        priority=90,
    ),
    HighlightRule(
        name="warning",
        pattern=re.compile(r"(?i)\b(warning|warn|deprecated|caution|notice)\b"),
        style="yellow",
        label="WARN",
        priority=50,
    ),
    HighlightRule(
        name="link_down",
        pattern=re.compile(
            r"(?i)\b(line protocol is down|interface .* is down|link .* down)\b"
        ),
        style="yellow",
        label="DOWN",
        priority=60,
    ),
    HighlightRule(
        name="success",
        pattern=re.compile(
            r"(?i)(?<![A-Za-z])(ok|success|succeeded|completed|done|established|up/up)"
            r"(?![A-Za-z])"
        ),
        style="green",
        label="OK",
        priority=10,
    ),
)


def default_rules() -> HighlightRuleSet:
    """Return the bundled default rule set."""
    return HighlightRuleSet.from_rules(_DEFAULT_RULES)


# ---------------------------------------------------------------------------
# YAML loader
# ---------------------------------------------------------------------------

_ALLOWED_TOP_LEVEL = {"rules", "extends_defaults"}
_ALLOWED_RULE_KEYS = {"name", "pattern", "style", "label", "priority"}


def load_rules_from_file(path: str | Path) -> HighlightRuleSet:
    """Load rules from a YAML file.

    Raises :class:`TerminalhackError` for any I/O, parse, or validation
    failure (callers should surface this as a user-facing error rather
    than crashing).
    """
    p = Path(path).expanduser()
    if not p.is_file():
        raise TerminalhackError(f"highlight rules file not found: {p}")

    try:
        raw_bytes = p.read_bytes()
    except OSError as exc:
        raise TerminalhackError(f"cannot read highlight rules {p}: {exc}") from exc

    if len(raw_bytes) > _MAX_YAML_BYTES:
        raise TerminalhackError(
            f"highlight rules {p} exceeds {_MAX_YAML_BYTES} bytes; refusing to parse"
        )

    try:
        # safe_load: never enable arbitrary Python tag execution.
        data = yaml.safe_load(raw_bytes.decode("utf-8"))
    except yaml.YAMLError as exc:
        raise TerminalhackError(f"YAML parse error in {p}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise TerminalhackError(f"highlight rules {p} is not valid UTF-8: {exc}") from exc

    if data is None:
        raise TerminalhackError(f"highlight rules {p} is empty")
    if not isinstance(data, dict):
        raise TerminalhackError(
            f"highlight rules {p} must be a mapping at the top level "
            f"(got {type(data).__name__})"
        )

    return _build_rules(data, source=str(p))


def load_rules_from_str(text: str, *, source: str = "<string>") -> HighlightRuleSet:
    """Parse rules from an in-memory YAML string. Used by tests."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise TerminalhackError(f"YAML parse error in {source}: {exc}") from exc
    if data is None:
        raise TerminalhackError(f"highlight rules {source} is empty")
    if not isinstance(data, dict):
        raise TerminalhackError(
            f"highlight rules {source} must be a mapping at the top level "
            f"(got {type(data).__name__})"
        )
    return _build_rules(data, source=source)


def _build_rules(data: dict[str, Any], *, source: str) -> HighlightRuleSet:
    extra = set(data.keys()) - _ALLOWED_TOP_LEVEL
    if extra:
        raise TerminalhackError(
            f"unknown top-level keys in highlight rules {source}: {sorted(extra)}; "
            f"allowed: {sorted(_ALLOWED_TOP_LEVEL)}"
        )

    rules_raw = data.get("rules") or []
    if not isinstance(rules_raw, list):
        raise TerminalhackError(
            f"'rules' in {source} must be a list (got {type(rules_raw).__name__})"
        )
    extends = bool(data.get("extends_defaults", False))

    parsed: list[HighlightRule] = []
    seen_names: set[str] = set()
    for index, raw in enumerate(rules_raw):
        if not isinstance(raw, dict):
            raise TerminalhackError(
                f"rule #{index} in {source} must be a mapping "
                f"(got {type(raw).__name__})"
            )
        unknown = set(raw.keys()) - _ALLOWED_RULE_KEYS
        if unknown:
            raise TerminalhackError(
                f"rule #{index} in {source} has unknown keys: {sorted(unknown)}; "
                f"allowed: {sorted(_ALLOWED_RULE_KEYS)}"
            )
        name = raw.get("name")
        if not isinstance(name, str) or not name.strip():
            raise TerminalhackError(
                f"rule #{index} in {source} must have a non-empty 'name'"
            )
        name = name.strip()
        if name in seen_names:
            raise TerminalhackError(
                f"duplicate rule name {name!r} in {source}"
            )
        seen_names.add(name)

        pattern_str = raw.get("pattern")
        if not isinstance(pattern_str, str) or not pattern_str:
            raise TerminalhackError(
                f"rule {name!r} in {source} must have a non-empty 'pattern'"
            )
        if len(pattern_str) > _MAX_PATTERN_CHARS:
            raise TerminalhackError(
                f"rule {name!r} pattern exceeds {_MAX_PATTERN_CHARS} chars"
            )
        try:
            compiled = re.compile(pattern_str)
        except re.error as exc:
            raise TerminalhackError(
                f"rule {name!r} in {source} has invalid regex: {exc}"
            ) from exc

        style = raw.get("style", "")
        if not isinstance(style, str):
            raise TerminalhackError(
                f"rule {name!r} 'style' must be a string in {source}"
            )

        label = raw.get("label", "")
        if not isinstance(label, str):
            raise TerminalhackError(
                f"rule {name!r} 'label' must be a string in {source}"
            )

        priority_raw = raw.get("priority", 0)
        if not isinstance(priority_raw, int) or isinstance(priority_raw, bool):
            raise TerminalhackError(
                f"rule {name!r} 'priority' must be an int in {source}"
            )

        parsed.append(
            HighlightRule(
                name=name,
                pattern=compiled,
                style=style,
                label=label,
                priority=priority_raw,
            )
        )

    if extends:
        # Defaults go *after* user rules so user priority wins on ties; but
        # since we sort by descending priority, low-priority defaults still
        # only kick in for unmatched lines.
        parsed.extend(_DEFAULT_RULES)

    return HighlightRuleSet.from_rules(parsed)
