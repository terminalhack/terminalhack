"""Single-line command bar with up/down history navigation."""

from __future__ import annotations

from typing import ClassVar

from textual import events, on
from textual.binding import Binding
from textual.message import Message
from textual.widgets import Input

_HISTORY_LIMIT = 200


class CommandBar(Input):
    """Bottom command bar: emits :class:`CommandSubmitted` when user hits Enter."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("up", "history_prev", "prev cmd", show=False),
        Binding("down", "history_next", "next cmd", show=False),
        Binding("ctrl+l", "clear", "clear", show=False),
    ]

    DEFAULT_CSS = """
    CommandBar {
        background: $boost;
        border: none;
        height: 3;
    }
    """

    class CommandSubmitted(Message):
        def __init__(self, command: str) -> None:
            super().__init__()
            self.command = command

    def __init__(self) -> None:
        super().__init__(placeholder="command (Enter to run, Ctrl+L clears)")
        self._history: list[str] = []
        self._history_idx: int | None = None
        self._draft: str = ""

    @on(Input.Submitted)
    def _on_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        cmd = event.value.strip()
        if not cmd:
            return
        if not self._history or self._history[-1] != cmd:
            self._history.append(cmd)
            if len(self._history) > _HISTORY_LIMIT:
                self._history = self._history[-_HISTORY_LIMIT:]
        self._history_idx = None
        self._draft = ""
        self.value = ""
        self.post_message(self.CommandSubmitted(command=cmd))

    def action_history_prev(self) -> None:
        if not self._history:
            return
        if self._history_idx is None:
            self._draft = self.value
            self._history_idx = len(self._history) - 1
        elif self._history_idx > 0:
            self._history_idx -= 1
        self.value = self._history[self._history_idx]
        self.cursor_position = len(self.value)

    def action_history_next(self) -> None:
        if self._history_idx is None:
            return
        if self._history_idx >= len(self._history) - 1:
            self._history_idx = None
            self.value = self._draft
        else:
            self._history_idx += 1
            self.value = self._history[self._history_idx]
        self.cursor_position = len(self.value)

    def action_clear(self) -> None:
        self.value = ""
        self._history_idx = None

    async def _on_key(self, event: events.Key) -> None:  # pragma: no cover - UI plumbing
        # Make sure plain typing resets the history scroll.
        if event.is_printable and self._history_idx is not None:
            self._history_idx = None
        await super()._on_key(event)
