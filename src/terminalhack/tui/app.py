"""The interactive Textual application.

Layout
------
::

    ┌────────────────────────────────────────────────────────────┐
    │  Header (app title + binding hints)                        │
    ├──────────────┬─────────────────────────────────────────────┤
    │ InventoryTree│ OutputGrid (one DevicePane per selection)   │
    │              │                                             │
    │              │                                             │
    ├──────────────┴─────────────────────────────────────────────┤
    │ CommandBar  (Enter to run)                                 │
    ├────────────────────────────────────────────────────────────┤
    │ SessionFooter (counters + concurrency + log dir)           │
    └────────────────────────────────────────────────────────────┘

Execution model
---------------
When the user submits a command, the app:

1. Snapshots ``InventoryTree.selected`` into a list of devices.
2. Builds an :class:`~terminalhack.exec.engine.ExecutionPlan`.
3. Spawns an asyncio worker that runs the plan against a per-session
   :class:`~terminalhack.ssh.pool.ConnectionPool`, with a :class:`TuiEventSink`
   forwarding events into the app message queue.
4. Widget message handlers update the panes and footer in real time.

A single execution at a time is enforced. Re-submitting while a session is in
flight surfaces a notification rather than queuing implicitly: real users want
explicit feedback, and queueing tends to surprise them.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, ClassVar

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Footer, Header

from terminalhack.auth.credentials import CredentialResolver
from terminalhack.exec.engine import make_plan, run_plan
from terminalhack.exec.events import (
    CommandEnd,
    CommandStart,
    DeviceConnected,
    DeviceEnd,
    DeviceFailed,
    DeviceStart,
    OutputChunkEvent,
    SessionEnd,
    SessionStart,
)
from terminalhack.highlight import HighlightRuleSet, default_rules
from terminalhack.inventory import Inventory
from terminalhack.ssh.client import ConnectOptions
from terminalhack.ssh.pool import ConnectionPool
from terminalhack.storage import LogStorageSink
from terminalhack.tui.messages import EngineEvent
from terminalhack.tui.screens import HelpScreen
from terminalhack.tui.sinks import TuiEventSink
from terminalhack.tui.widgets import (
    CommandBar,
    InventoryTree,
    OutputGrid,
    SessionFooter,
)
from terminalhack.utils.logging import get_logger
from terminalhack.utils.paths import data_dir

if TYPE_CHECKING:
    from terminalhack.inventory.models import Device

_log = get_logger(__name__)


class TerminalhackApp(App[None]):
    """Top-level Textual application."""

    TITLE = "terminalhack"
    SUB_TITLE = "multi-device SSH"

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("f1", "help", "help"),
        Binding("f5", "submit", "run"),
        Binding("f3", "toggle_highlight", "highlight"),
        Binding("ctrl+c", "cancel", "cancel"),
        Binding("ctrl+q", "quit", "quit", show=True),
        Binding("ctrl+l", "focus_input", "command", show=False),
    ]

    DEFAULT_CSS = """
    Screen {
        layout: vertical;
        background: $surface;
    }
    #main {
        layout: horizontal;
        height: 1fr;
    }
    #left-pane {
        width: 32;
        min-width: 24;
        max-width: 50;
        background: $panel;
        border-right: tall $surface-darken-1;
    }
    #right-pane {
        layout: vertical;
        width: 1fr;
    }
    OutputGrid { height: 1fr; }
    CommandBar { dock: bottom; }
    SessionFooter { dock: bottom; }
    """

    def __init__(
        self,
        inventory: Inventory,
        *,
        concurrency: int = 16,
        highlight_rules: HighlightRuleSet | None = None,
    ) -> None:
        super().__init__()
        self.inventory = inventory
        self.concurrency = concurrency
        # Active rule set; ``None`` means highlighting is off. We remember the
        # last non-None set so the F3 toggle can flip back on without losing
        # the user's CLI-supplied rules.
        self._highlight_rules: HighlightRuleSet | None = highlight_rules
        self._highlight_remembered: HighlightRuleSet = highlight_rules or default_rules()
        self._resolver = CredentialResolver()
        self._tree: InventoryTree | None = None
        self._grid: OutputGrid | None = None
        self._cmd: CommandBar | None = None
        self._footer: SessionFooter | None = None
        self._exec_task: asyncio.Task[None] | None = None

    # ----------------------------------------------------------------- compose

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        with Horizontal(id="main"):
            self._tree = InventoryTree(self.inventory)
            yield Vertical(self._tree, id="left-pane")
            with Vertical(id="right-pane"):
                self._grid = OutputGrid(highlight_rules=self._highlight_rules)
                yield self._grid
        self._cmd = CommandBar()
        yield self._cmd
        self._footer = SessionFooter()
        self._footer.concurrency = self.concurrency
        self._footer.note = f"data: {data_dir()}"
        yield self._footer
        yield Footer()

    # ----------------------------------------------------------------- actions

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def action_focus_input(self) -> None:
        if self._cmd is not None:
            self._cmd.focus()

    async def action_submit(self) -> None:
        if self._cmd is None:
            return
        # Treat F5 as "run whatever is in the command bar". If empty, no-op
        # but flash the input so users notice.
        if not self._cmd.value.strip():
            self._cmd.focus()
            self.notify("type a command first", severity="warning")
            return
        # ``Input.action_submit`` is a coroutine in current Textual; awaiting
        # keeps the action handler's contract clean and lets Textual chain
        # follow-up work (validation, message dispatch) deterministically.
        await self._cmd.action_submit()

    def action_cancel(self) -> None:
        task = self._exec_task
        if task is None or task.done():
            self.notify("nothing running", severity="warning")
            return
        task.cancel()
        self.notify("cancelling current session…", severity="warning")

    def action_toggle_highlight(self) -> None:
        """Flip output highlighting on/off without losing the user's rule set."""
        if self._grid is None:
            return
        if self._highlight_rules is None:
            self._highlight_rules = self._highlight_remembered
            self._grid.set_highlight_rules(self._highlight_rules)
            self.notify("highlight: on", severity="information")
        else:
            self._highlight_remembered = self._highlight_rules
            self._highlight_rules = None
            self._grid.set_highlight_rules(None)
            self.notify("highlight: off", severity="information")

    # -------------------------------------------------------------- selection

    def on_inventory_tree_selection_changed(self, event: InventoryTree.SelectionChanged) -> None:
        if self._footer is not None:
            self._footer.selected = len(event.devices)

    # ---------------------------------------------------------------- command

    def on_command_bar_command_submitted(self, event: CommandBar.CommandSubmitted) -> None:
        if self._exec_task is not None and not self._exec_task.done():
            self.notify("a session is already running", severity="warning")
            # Push the user's submitted text back so they don't lose it.
            if self._cmd is not None:
                self._cmd.value = event.command
            return

        devices = self._snapshot_devices()
        if not devices:
            self.notify("no devices selected", severity="warning")
            if self._tree is not None:
                self._tree.focus()
            return

        plan = make_plan(devices, [event.command], label=f"tui:{event.command[:32]}")
        if self._grid is not None:
            self._grid.reset([(d.name, d.host) for d in devices])
        if self._footer is not None:
            self._footer.session_id = ""
            self._footer.running = 0
            self._footer.success = 0
            self._footer.failed = 0

        self._exec_task = asyncio.create_task(self._run(plan, devices))

    def _snapshot_devices(self) -> list[Device]:
        if self._tree is None:
            return []
        names = self._tree.selected
        return [d for d in self.inventory.devices if d.name in names]

    async def _run(self, plan, devices: list[Device]) -> None:  # type: ignore[no-untyped-def]
        sinks = [TuiEventSink(self), LogStorageSink()]
        try:
            async with ConnectionPool(
                self.inventory,
                self._resolver,
                options=ConnectOptions(),
                max_concurrency=self.concurrency,
            ) as pool:
                await run_plan(pool, plan, sinks, max_concurrency=self.concurrency)
        except asyncio.CancelledError:
            self.notify("session cancelled", severity="warning")
            raise
        except Exception as exc:  # pragma: no cover - surfaced in UI
            _log.exception("execution_failed", error=str(exc))
            self.notify(f"execution failed: {exc}", severity="error")

    # ---------------------------------------------------------- engine events

    def on_engine_event(self, message: EngineEvent) -> None:
        ev = message.event
        if self._grid is None or self._footer is None:
            return

        if isinstance(ev, SessionStart):
            self._footer.session_id = ev.session_id
            self._footer.note = f"label: {ev.label}" if ev.label else self._footer.note
        elif isinstance(ev, DeviceStart):
            pane = self._grid.pane(ev.device)
            if pane is not None:
                pane.set_status("connecting")
            self._footer.running += 1
        elif isinstance(ev, DeviceConnected):
            pane = self._grid.pane(ev.device)
            if pane is not None:
                pane.set_status("connected")
        elif isinstance(ev, CommandStart):
            pane = self._grid.pane(ev.device)
            if pane is not None:
                pane.set_status("running", command=ev.command)
                pane.write_command(ev.command)
        elif isinstance(ev, OutputChunkEvent):
            pane = self._grid.pane(ev.device)
            if pane is not None and ev.chunk is not None:
                pane.write_chunk(ev.chunk.text, is_stderr=ev.chunk.stream == "stderr")
        elif isinstance(ev, CommandEnd):
            pane = self._grid.pane(ev.device)
            if pane is not None:
                if ev.error:
                    pane.write_error(f"-- error: {ev.error}")
                pane.write_status(f"-- end ({ev.duration_seconds:.2f}s)")
                pane.set_status(pane.status, duration=ev.duration_seconds)
        elif isinstance(ev, DeviceFailed):
            # Paint only - DeviceEnd is the authoritative counter source.
            pane = self._grid.pane(ev.device)
            if pane is not None:
                pane.set_status("failed")
                pane.write_error(f"FAILED [{ev.error_type}] {ev.error}")
        elif isinstance(ev, DeviceEnd):
            pane = self._grid.pane(ev.device)
            if pane is not None and pane.status != "failed":
                pane.set_status("ok" if ev.success else "failed")
            self._footer.running = max(0, self._footer.running - 1)
            if ev.success:
                self._footer.success += 1
            else:
                self._footer.failed += 1
        elif isinstance(ev, SessionEnd):
            self._footer.running = 0
            self._footer.success = ev.success_count
            self._footer.failed = ev.failed_count
            duration = f"{ev.duration_seconds:.2f}s"
            self.notify(
                f"session done · ok {ev.success_count} · fail {ev.failed_count} · {duration}",
                severity="information" if ev.failed_count == 0 else "warning",
            )
