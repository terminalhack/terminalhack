"""TUI-side adapter that turns engine events into Textual messages.

The execution engine runs on background asyncio tasks; widgets must only be
touched from the main thread. This sink fan-outs by calling
``app.call_from_thread`` to enqueue an :class:`EngineEvent` message on the
app, which then routes to the right widget via Textual's message handlers.
"""

from __future__ import annotations

from typing import Any

from terminalhack.exec.events import ExecutionEvent
from terminalhack.exec.sinks import EventSink
from terminalhack.tui.messages import EngineEvent


class TuiEventSink(EventSink):
    """Forward execution events into a running Textual ``App``."""

    def __init__(self, app: Any) -> None:
        self._app = app

    async def handle(self, event: ExecutionEvent) -> None:
        # ``post_message`` is safe to call from any task because Textual queues
        # the message and processes it on its event loop. We don't await
        # delivery: keeping this non-blocking guarantees the engine never stalls
        # on UI work.
        self._app.post_message(EngineEvent(event=event))

    async def aclose(self) -> None:  # pragma: no cover - nothing to release
        return None
