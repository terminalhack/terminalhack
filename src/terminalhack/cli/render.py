"""Rich-based renderer that turns engine events into a live console view.

Implements an :class:`EventSink` that renders one panel per device with the
latest output, plus a session header showing aggregate progress. Designed to
behave well in non-TTY environments too: when stdout is redirected, it falls
back to an append-only line stream rather than trying to use cursor moves.
"""

from __future__ import annotations

import sys
from collections import OrderedDict
from typing import Any

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

from terminalhack.exec.events import (
    CommandEnd,
    CommandStart,
    DeviceConnected,
    DeviceEnd,
    DeviceFailed,
    DeviceStart,
    ExecutionEvent,
    OutputChunkEvent,
    SessionEnd,
    SessionStart,
    StepSkipped,
)
from terminalhack.exec.sinks import EventSink
from terminalhack.highlight import HighlightRuleSet

# How many tail lines to keep visible per device while streaming. Logs hold
# the full output; this is just for the live view.
TAIL_LINES_PER_DEVICE = 12


class LiveConsoleRenderer(EventSink):
    """Live multi-device renderer using ``rich.live.Live``.

    Behaviour notes:

    * Status icons: ⏳ pending, 🔌 connecting, ▶ running, ✅ ok, ❌ failed.
    * Each device pane keeps the last :data:`TAIL_LINES_PER_DEVICE` non-empty
      lines so dashboards stay digestible even for verbose commands.
    * If stderr is not a TTY (e.g. piping to file), we drop the live display
      and just print a flat event log instead.
    """

    def __init__(
        self,
        *,
        console: Console | None = None,
        max_columns: int = 2,
        highlight_rules: HighlightRuleSet | None = None,
    ) -> None:
        self._console = console or Console(stderr=True)
        self._is_tty = self._console.is_terminal
        self._live: Live | None = None
        self._max_columns = max(1, max_columns)
        self._devices: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._session: dict[str, Any] = {
            "label": "",
            "started": False,
            "success": 0,
            "failed": 0,
        }
        # ``_stop_live`` is invoked twice in normal flow: once from the
        # ``SessionEnd`` event handler (so it fires immediately when the engine
        # finishes) and once from ``aclose`` (so the broker can guarantee
        # cleanup even if SessionEnd was never emitted, e.g. on an early
        # exception). The TTY branch is naturally idempotent via
        # ``self._live is not None``; the non-TTY branch needs an explicit
        # latch so we don't print a duplicate "session end" summary line.
        self._closed = False
        # When None we skip rule evaluation entirely (zero overhead). Callers
        # who want defaults pass ``default_rules()`` explicitly.
        self._rules = highlight_rules

    async def handle(self, event: ExecutionEvent) -> None:
        if isinstance(event, SessionStart):
            self._on_session_start(event)
        elif isinstance(event, DeviceStart):
            self._device(event.device).update(status="connecting", spinner=True)
        elif isinstance(event, DeviceConnected):
            d = self._device(event.device)
            d.update(status="connected", spinner=True)
        elif isinstance(event, CommandStart):
            d = self._device(event.device)
            d["status"] = "running"
            d["spinner"] = True
            d["current_command"] = event.command
            # Playbook events carry a step name; surface it so users see which
            # step a command belongs to without grepping the YAML.
            if event.step_name and event.total_steps:
                header = (
                    f"$ [{event.index + 1}/{event.total_steps} {event.step_name}] "
                    f"{event.command}"
                )
            else:
                header = f"$ {event.command}"
            self._append_line(event.device, header, style="bold cyan")
        elif isinstance(event, StepSkipped):
            self._append_line(
                event.device,
                f"-- skip [{event.step_index + 1}/{event.total_steps} "
                f"{event.step_name}]: {event.reason}",
                style="dim italic",
            )
        elif isinstance(event, OutputChunkEvent) and event.chunk is not None:
            for line in event.chunk.text.splitlines():
                self._append_line(event.device, line)
        elif isinstance(event, CommandEnd):
            d = self._device(event.device)
            note = f"({event.duration_seconds:.2f}s)"
            if event.error:
                self._append_line(event.device, f"-- error: {event.error}", style="red")
            self._append_line(event.device, f"-- end {note}", style="dim")
            d["last_duration"] = event.duration_seconds
        elif isinstance(event, DeviceFailed):
            d = self._device(event.device)
            d["status"] = "failed"
            d["spinner"] = False
            d["error"] = event.error
            self._append_line(
                event.device, f"FAILED [{event.error_type}] {event.error}", style="red bold"
            )
        elif isinstance(event, DeviceEnd):
            d = self._device(event.device)
            d["spinner"] = False
            if d.get("status") not in {"failed"}:
                d["status"] = "ok" if event.success else "failed"
        elif isinstance(event, SessionEnd):
            self._session["success"] = event.success_count
            self._session["failed"] = event.failed_count
            self._session["duration"] = event.duration_seconds
            self._refresh()
            self._stop_live()

        self._refresh()

    async def aclose(self) -> None:
        self._stop_live()

    # Internal -----------------------------------------------------------------

    def _device(self, name: str) -> dict[str, Any]:
        if name not in self._devices:
            self._devices[name] = {
                "name": name,
                "status": "pending",
                "spinner": False,
                "current_command": "",
                "lines": [],
                "error": None,
            }
        return self._devices[name]

    def _append_line(self, device: str, line: str, *, style: str | None = None) -> None:
        if not line:
            return
        # Apply highlight rules only when the caller did not pre-style the line
        # (prevents overriding deliberate command-header / step-skip styling).
        if style is None and self._rules is not None:
            style = self._rules.style_for(line)
        d = self._device(device)
        d["lines"].append((line, style))
        if len(d["lines"]) > TAIL_LINES_PER_DEVICE * 4:
            d["lines"] = d["lines"][-TAIL_LINES_PER_DEVICE * 4 :]
        if not self._is_tty:
            # Non-TTY: stream lines directly, prefixed with device name.
            prefix = Text(f"[{device}] ", style="bold")
            body = Text(line, style=style or "")
            self._console.print(prefix + body)

    def _on_session_start(self, e: SessionStart) -> None:
        self._session["label"] = e.label
        self._session["started"] = True
        for name in e.devices:
            self._device(name)
        if self._is_tty:
            self._live = Live(
                self._render(),
                console=self._console,
                refresh_per_second=8,
                transient=False,
            )
            self._live.start()
        else:
            cmds = " ; ".join(e.commands)
            self._console.print(
                f"[bold]session start[/bold] devices={len(e.devices)} commands={cmds!r}"
            )

    def _stop_live(self) -> None:
        if self._closed:
            return
        if self._live is not None:
            self._live.update(self._render(), refresh=True)
            self._live.stop()
            self._live = None
        elif not self._is_tty:
            s = self._session
            self._console.print(
                f"[bold]session end[/bold] success={s.get('success', 0)} "
                f"failed={s.get('failed', 0)} "
                f"duration={s.get('duration', 0):.2f}s"
            )
        self._closed = True

    def _refresh(self) -> None:
        if self._live is not None:
            self._live.update(self._render(), refresh=False)

    def _render(self) -> Group:
        header = self._render_header()
        device_panels = [self._render_device(d) for d in self._devices.values()]
        if not device_panels:
            return Group(header)
        return Group(header, _grid(device_panels, columns=self._max_columns))

    def _render_header(self) -> Panel:
        s = self._session
        total = len(self._devices)
        running = sum(1 for d in self._devices.values() if d["status"] == "running")
        ok = sum(1 for d in self._devices.values() if d["status"] == "ok")
        failed = sum(1 for d in self._devices.values() if d["status"] == "failed")
        title = Text(f"terminalhack · {s.get('label', '')}", style="bold")
        body = Text.assemble(
            (f"devices: {total}  ", "white"),
            (f"running: {running}  ", "yellow"),
            (f"ok: {ok}  ", "green"),
            (f"failed: {failed}", "red"),
        )
        return Panel(body, title=title, border_style="cyan")

    def _render_device(self, d: dict[str, Any]) -> Panel:
        status = d["status"]
        icon = _STATUS_ICONS.get(status, "·")
        title_parts: list[Any] = []
        if d.get("spinner") and self._is_tty:
            title_parts.append(Spinner("dots", style="yellow"))
            title_parts.append(" ")
        title_parts.append(Text(f"{icon} {d['name']}", style=_STATUS_STYLES.get(status, "white")))
        if d.get("current_command"):
            title_parts.append(Text(f"  {d['current_command']}", style="dim"))
        title = Text.assemble(*((p, "") if isinstance(p, str) else p for p in title_parts))

        body_lines: list[Text] = []
        for line, style in d["lines"][-TAIL_LINES_PER_DEVICE:]:
            body_lines.append(Text(line, style=style or ""))
        if d.get("error"):
            body_lines.append(Text(f"error: {d['error']}", style="red"))
        body = Group(*body_lines) if body_lines else Text("(no output yet)", style="dim")

        border = "red" if status == "failed" else "green" if status == "ok" else "white"
        return Panel(body, title=title, border_style=border, padding=(0, 1))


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


def _grid(panels: list[Panel], *, columns: int) -> Table:
    table = Table.grid(expand=True, padding=(0, 1))
    for _ in range(columns):
        table.add_column(ratio=1)
    row: list[Panel] = []
    for p in panels:
        row.append(p)
        if len(row) == columns:
            table.add_row(*row)
            row = []
    if row:
        while len(row) < columns:
            row.append(Panel(Text(""), border_style="black"))
        table.add_row(*row)
    return table


def make_default_console() -> Console:
    """Console that always writes to stderr so stdout stays piping-friendly."""
    return Console(stderr=True, force_terminal=sys.stderr.isatty())
