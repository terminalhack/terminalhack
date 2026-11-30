"""Status bar showing current session counters and configuration."""

from __future__ import annotations

from rich.text import Text
from textual.reactive import reactive
from textual.widgets import Static


class SessionFooter(Static):
    """Single-line footer with selection / session / log location info."""

    DEFAULT_CSS = """
    SessionFooter {
        height: 1;
        background: $boost;
        color: $text;
        padding: 0 1;
    }
    """

    selected: reactive[int] = reactive(0)
    running: reactive[int] = reactive(0)
    success: reactive[int] = reactive(0)
    failed: reactive[int] = reactive(0)
    concurrency: reactive[int] = reactive(16)
    session_id: reactive[str] = reactive("")
    note: reactive[str] = reactive("")

    def render(self) -> Text:
        parts: list[tuple[str, str]] = [
            ("selected ", "dim"),
            (f"{self.selected}", "bold"),
            ("  · ", "dim"),
        ]
        if self.session_id:
            parts.extend([("session ", "dim"), (f"{self.session_id[:12]}", "magenta"), ("  ", "")])
        parts.extend(
            [
                ("running ", "yellow"),
                (f"{self.running}", "yellow bold"),
                ("  ok ", "green"),
                (f"{self.success}", "green bold"),
                ("  fail ", "red"),
                (f"{self.failed}", "red bold"),
                ("  · concurrency ", "dim"),
                (f"{self.concurrency}", "white"),
            ]
        )
        if self.note:
            parts.extend([("  · ", "dim"), (self.note, "white")])
        return Text.assemble(*parts)
