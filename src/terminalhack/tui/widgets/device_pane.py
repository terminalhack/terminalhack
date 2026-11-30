"""Single device output pane: header (status + command + duration) + log."""

from __future__ import annotations

import re

from rich.text import Text
from textual.app import ComposeResult
from textual.reactive import reactive
from textual.widget import Widget
from textual.widgets import Label, RichLog

from terminalhack.highlight import HighlightRuleSet

# ANSI escape sequences leak through Cisco / vendor consoles routinely;
# stripping them here keeps the RichLog readable. Engine logs still keep raw
# bytes on disk, so this is purely cosmetic.
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

_STATUS_ICONS = {
    "pending": "⏳",
    "connecting": "🔌",
    "connected": "▶",
    "running": "▶",
    "ok": "✅",
    "failed": "❌",
}

_STATUS_STYLES = {
    "pending": "dim",
    "connecting": "yellow",
    "connected": "yellow",
    "running": "cyan",
    "ok": "green bold",
    "failed": "red bold",
}


class DevicePane(Widget):
    """One device's live transcript: header + scrolling log."""

    DEFAULT_CSS = """
    DevicePane {
        layout: vertical;
        border: round $surface;
        height: 1fr;
        min-height: 8;
        padding: 0;
    }
    DevicePane.-running { border: round $accent; }
    DevicePane.-ok      { border: round $success; }
    DevicePane.-failed  { border: round $error; }

    DevicePane > .pane-header {
        height: 1;
        background: $boost;
        color: $text;
        padding: 0 1;
    }
    DevicePane > RichLog {
        height: 1fr;
        scrollbar-size: 0 1;
        background: $surface;
        padding: 0 1;
    }
    """

    status: reactive[str] = reactive("pending")
    current_command: reactive[str] = reactive("")
    duration: reactive[float] = reactive(0.0)

    def __init__(
        self,
        device_name: str,
        host: str,
        *,
        highlight_rules: HighlightRuleSet | None = None,
    ) -> None:
        super().__init__()
        self.device_name = device_name
        self.host = host
        self._log: RichLog | None = None
        self._header: Label | None = None
        # Optional: when set, plain stdout lines are matched against rules
        # and colored accordingly. Stderr lines keep their canonical "red"
        # styling regardless (errors should never be silently downgraded).
        self._rules = highlight_rules

    def compose(self) -> ComposeResult:
        self._header = Label(self._render_header(), classes="pane-header")
        self._log = RichLog(highlight=False, markup=False, wrap=False, auto_scroll=True)
        yield self._header
        yield self._log

    # --------------------------------------------------- public write surface

    def write_chunk(self, text: str, *, is_stderr: bool = False) -> None:
        """Append a chunk of remote output. Multi-line is preserved."""
        if not text:
            return
        cleaned = _ANSI_RE.sub("", text)
        for line in cleaned.splitlines() or [""]:
            if is_stderr:
                style = "red"
            elif self._rules is not None and line:
                # Highlight match returns a Rich style string or None.
                style = self._rules.style_for(line) or ""
            else:
                style = ""
            self._safe_write(Text(line, style=style))

    def set_highlight_rules(self, rules: HighlightRuleSet | None) -> None:
        """Hot-swap the highlight rule set (e.g. user toggles 'h' in TUI)."""
        self._rules = rules

    def write_status(self, text: str, *, style: str = "dim") -> None:
        """Write a meta line (e.g. ``-- end (0.42s)``)."""
        self._safe_write(Text(text, style=style))

    def write_command(self, command: str) -> None:
        self._safe_write(Text(f"$ {command}", style="bold cyan"))

    def write_error(self, message: str) -> None:
        self._safe_write(Text(message, style="red bold"))

    # ------------------------------------------------------------ status sync

    def set_status(self, status: str, *, command: str | None = None, duration: float | None = None) -> None:
        self.status = status
        if command is not None:
            self.current_command = command
        if duration is not None:
            self.duration = duration
        self._refresh_classes()
        if self._header is not None:
            self._header.update(self._render_header())

    # ------------------------------------------------------------- internals

    def _safe_write(self, content: Text) -> None:
        if self._log is not None:
            self._log.write(content)

    def _render_header(self) -> Text:
        icon = _STATUS_ICONS.get(self.status, "·")
        style = _STATUS_STYLES.get(self.status, "white")
        parts: list[tuple[str, str]] = [(f"{icon} ", style), (self.device_name, "bold")]
        parts.append((f"  {self.host}", "dim"))
        if self.current_command:
            parts.append((f"  · {self.current_command}", "white"))
        if self.duration:
            parts.append((f"  ({self.duration:.2f}s)", "dim"))
        return Text.assemble(*parts)

    def _refresh_classes(self) -> None:
        cls = {
            "running": "-running",
            "connecting": "-running",
            "connected": "-running",
            "ok": "-ok",
            "failed": "-failed",
        }.get(self.status)
        for c in ("-running", "-ok", "-failed"):
            self.remove_class(c)
        if cls:
            self.add_class(cls)
