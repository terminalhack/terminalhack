"""Modal help screen listing keybindings."""

from __future__ import annotations

from typing import ClassVar

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Center, Container
from textual.screen import ModalScreen
from textual.widgets import Button, Static

_HELP_TEXT = """\
[b]terminalhack TUI[/b]

[b cyan]Global[/b cyan]
  F1            Help (this screen)
  F3            Toggle output highlighting on/off
  F5 / Enter    Run command on current selection
  Ctrl+C        Cancel running session
  Ctrl+L        Clear command bar
  Ctrl+Q        Quit

[b cyan]Inventory tree[/b cyan]
  ↑/↓           Move cursor
  Space / Enter Toggle selection (device or whole group)
  a             Select all devices
  x             Clear selection
  e             Expand all groups

[b cyan]Output grid[/b cyan]
  Tab           Cycle focus between panes
  PgUp/PgDn     Scroll focused pane
  Home/End      Jump to top / bottom of focused pane

[b cyan]Command bar[/b cyan]
  Up/Down       Cycle through command history
  Enter         Submit command
"""


class HelpScreen(ModalScreen[None]):
    """Centered modal that closes on Escape or button click."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "dismiss", "close", show=True),
        Binding("f1", "dismiss", "close", show=False),
    ]

    DEFAULT_CSS = """
    HelpScreen { align: center middle; }
    HelpScreen > Container {
        width: 60;
        height: auto;
        max-height: 80%;
        padding: 1 2;
        background: $panel;
        border: heavy $primary;
    }
    HelpScreen Static#help-body { padding: 0 1 1 1; }
    HelpScreen Center { padding: 1 0 0 0; }
    """

    def compose(self) -> ComposeResult:
        with Container():
            yield Static(_HELP_TEXT, id="help-body")
            with Center():
                yield Button("Close", variant="primary", id="close")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "close":
            self.dismiss()
