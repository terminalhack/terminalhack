"""Adaptive grid of :class:`DevicePane` widgets.

The grid recomputes its column count whenever the container is resized or the
set of devices changes. Wider terminals get more columns; the heuristic keeps
each pane at least 32 cells wide so headers stay readable.
"""

from __future__ import annotations

from textual import events
from textual.containers import Grid
from textual.geometry import Size

from terminalhack.highlight import HighlightRuleSet
from terminalhack.tui.widgets.device_pane import DevicePane

_MIN_PANE_WIDTH = 32


class OutputGrid(Grid):
    """Grid container that lays out one :class:`DevicePane` per device."""

    DEFAULT_CSS = """
    OutputGrid {
        grid-size: 1;
        grid-rows: 1fr;
        grid-columns: 1fr;
        grid-gutter: 1;
        padding: 0 1;
    }
    """

    def __init__(self, *, highlight_rules: HighlightRuleSet | None = None) -> None:
        super().__init__()
        self._panes: dict[str, DevicePane] = {}
        # The grid owns the "current rule set" so newly-created panes inherit
        # whatever the user toggled most recently. Existing panes are also
        # re-keyed via :meth:`set_highlight_rules` for hot-swaps.
        self._rules = highlight_rules

    # ---------------------------------------------------------------- public

    def reset(self, devices: list[tuple[str, str]]) -> None:
        """Replace all panes with one per (name, host) tuple."""
        for child in list(self.children):
            child.remove()
        self._panes.clear()
        for name, host in devices:
            pane = DevicePane(name, host, highlight_rules=self._rules)
            self._panes[name] = pane
            self.mount(pane)
        self._reflow_columns()

    def pane(self, device_name: str) -> DevicePane | None:
        return self._panes.get(device_name)

    def set_highlight_rules(self, rules: HighlightRuleSet | None) -> None:
        """Apply ``rules`` to all current and future panes."""
        self._rules = rules
        for pane in self._panes.values():
            pane.set_highlight_rules(rules)

    # --------------------------------------------------------- layout helper

    def on_resize(self, event: events.Resize) -> None:
        self._reflow_columns(event.size)

    def _reflow_columns(self, size: Size | None = None) -> None:
        n = len(self._panes)
        if n == 0:
            self.styles.grid_size_columns = 1
            self.styles.grid_size_rows = 1
            return
        width = (size or self.size).width or _MIN_PANE_WIDTH * 2
        cols = max(1, min(n, width // _MIN_PANE_WIDTH))
        # Keep the grid roughly square but never collapse rows below 1.
        rows = (n + cols - 1) // cols
        self.styles.grid_size_columns = cols
        self.styles.grid_size_rows = max(1, rows)
