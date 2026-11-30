"""Output highlight rules.

See :mod:`terminalhack.highlight.rules` for the rule data model and YAML
loader. Renderers (CLI live view, TUI device panes) consume a
:class:`HighlightRuleSet` to colorise streamed lines.
"""

from terminalhack.highlight.rules import (
    HighlightMatch,
    HighlightRule,
    HighlightRuleSet,
    default_rules,
    load_rules_from_file,
    load_rules_from_str,
)

__all__ = [
    "HighlightMatch",
    "HighlightRule",
    "HighlightRuleSet",
    "default_rules",
    "load_rules_from_file",
    "load_rules_from_str",
]
