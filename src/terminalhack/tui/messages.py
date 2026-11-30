"""Textual messages used to bridge the execution engine to widgets.

We never mutate widgets from the engine's worker tasks directly. Instead the
:class:`TuiEventSink` (see ``terminalhack.tui.sinks``) translates each
:class:`ExecutionEvent` into a Textual ``Message`` and posts it on the app
message queue. Widgets handle these messages on the main thread, which is the
only place Textual permits widget mutation.
"""

from __future__ import annotations

from dataclasses import dataclass

from textual.message import Message

from terminalhack.exec.events import ExecutionEvent


@dataclass
class EngineEvent(Message):
    """A single execution event delivered to the UI thread."""

    event: ExecutionEvent
