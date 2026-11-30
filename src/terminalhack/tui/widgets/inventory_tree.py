"""Group/device tree with checkbox-style selection.

We render groups as parent nodes and devices as leaves with a ``[x]`` / ``[ ]``
prefix. Selection state lives in :class:`InventoryTree.selected` so callers
(typically the app) can read it back when the user submits a command.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

from textual import on
from textual.binding import Binding
from textual.message import Message
from textual.widgets import Tree
from textual.widgets.tree import TreeNode

from terminalhack.inventory import Inventory
from terminalhack.inventory.models import Device


@dataclass
class _Payload:
    """Per-node tree payload. Either a device or a synthetic group marker."""

    kind: str  # "all" | "group" | "device"
    name: str  # device name OR group name OR ""
    device: Device | None = None
    group_devices: tuple[str, ...] = ()


class InventoryTree(Tree[_Payload]):
    """Tree of groups -> devices with multi-select via Space."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("space", "toggle_select", "toggle", show=True),
        Binding("a", "select_all", "select all", show=True),
        Binding("x", "clear", "clear", show=True),
        Binding("e", "expand_all", "expand all", show=False),
    ]

    DEFAULT_CSS = """
    InventoryTree {
        background: $panel;
        scrollbar-size: 0 1;
        padding: 0 1;
    }
    """

    class SelectionChanged(Message):
        """Raised whenever the selection set changes."""

        def __init__(self, devices: tuple[str, ...]) -> None:
            super().__init__()
            self.devices = devices

    def __init__(self, inventory: Inventory) -> None:
        super().__init__("inventory")
        self.inventory = inventory
        self.selected: set[str] = set()
        self.show_root = False
        self.guide_depth = 2

    def on_mount(self) -> None:
        self.populate()

    # ------------------------------------------------------------------ build

    def populate(self) -> None:
        self.clear()
        # All-devices virtual group makes "select all" obvious in the UI.
        all_node = self.root.add(
            self._fmt_group("all", len(self.inventory.devices), False),
            data=_Payload(
                kind="all",
                name="all",
                group_devices=tuple(d.name for d in self.inventory.devices),
            ),
            expand=False,
        )
        for d in self.inventory.devices:
            all_node.add_leaf(
                self._fmt_device(d, False),
                data=_Payload(kind="device", name=d.name, device=d),
            )

        for group in self.inventory.groups:
            members = tuple(d.name for d in group.devices)
            gnode = self.root.add(
                self._fmt_group(group.name, len(members), False),
                data=_Payload(kind="group", name=group.name, group_devices=members),
                expand=False,
            )
            for d in group.devices:
                gnode.add_leaf(
                    self._fmt_device(d, False),
                    data=_Payload(kind="device", name=d.name, device=d),
                )

    # ----------------------------------------------------------------- helpers

    @staticmethod
    def _fmt_device(device: Device, selected: bool) -> str:
        mark = "✔" if selected else " "
        tags = f" [dim]{','.join(device.tags)}[/dim]" if device.tags else ""
        return f"[{mark}] {device.name} [dim]{device.host}[/dim]{tags}"

    @staticmethod
    def _fmt_group(name: str, count: int, selected: bool) -> str:
        mark = "▣" if selected else "▢"
        return f"{mark} [b]{name}[/b]  [dim]({count})[/dim]"

    def _refresh_node(self, node: TreeNode[_Payload]) -> None:
        if node.data is None:
            return
        if node.data.kind == "device":
            assert node.data.device is not None
            node.label = self._fmt_device(node.data.device, node.data.name in self.selected)
        else:
            members = node.data.group_devices
            count = len(members)
            sel_in_group = sum(1 for m in members if m in self.selected)
            fully = sel_in_group == count and count > 0
            partial = 0 < sel_in_group < count
            mark = "▣" if fully else ("◫" if partial else "▢")
            node.label = (
                f"{mark} [b]{node.data.name}[/b]  [dim]({sel_in_group}/{count})[/dim]"
            )

    def _refresh_all(self) -> None:
        for node in self.root.children:
            self._refresh_node(node)
            for child in node.children:
                self._refresh_node(child)

    def _emit(self) -> None:
        self.post_message(
            self.SelectionChanged(devices=tuple(sorted(self.selected)))
        )

    # ----------------------------------------------------------------- actions

    def action_toggle_select(self) -> None:
        # Renamed from "action_toggle" to avoid clashing with
        # ``DOMNode.action_toggle`` (which has a different signature in
        # Textual). The user-visible "space" binding above is updated
        # accordingly.
        node = self.cursor_node
        if node is None or node.data is None:
            return
        if node.data.kind == "device":
            name = node.data.name
            if name in self.selected:
                self.selected.discard(name)
            else:
                self.selected.add(name)
        else:
            members = set(node.data.group_devices)
            if members.issubset(self.selected):
                self.selected -= members
            else:
                self.selected |= members
        self._refresh_all()
        self._emit()

    def action_select_all(self) -> None:
        self.selected = {d.name for d in self.inventory.devices}
        self._refresh_all()
        self._emit()

    def action_clear(self) -> None:
        self.selected.clear()
        self._refresh_all()
        self._emit()

    def action_expand_all(self) -> None:
        for node in self.root.children:
            node.expand()

    @on(Tree.NodeSelected)
    def _on_node_selected(self, event: Tree.NodeSelected[_Payload]) -> None:
        # Enter behaves the same as Space - toggle selection.
        event.stop()
        self.action_toggle_select()
