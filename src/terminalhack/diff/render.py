"""Rich-based renderers for :class:`DiffPair` objects.

We deliberately avoid third-party diff libraries: ``difflib`` already
gives us opcodes and unified diff text, and Rich handles the styling
needs (color, alignment, soft wrapping). The renderers stay pure
functions over a Console so the CLI command is just a thin glue layer.
"""

from __future__ import annotations

from collections.abc import Sequence

from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from terminalhack.diff.compare import DiffPair


def render_unified(console: Console, pair: DiffPair) -> None:
    """Render a single :class:`DiffPair` as a colorised unified diff."""
    console.print(_pair_header(pair))
    if not pair.unified:
        console.print("[dim]outputs are identical[/dim]")
        return
    # Rich's "diff" lexer paints +/- lines correctly for both light and
    # dark terminals, with no theme assumption from us.
    syntax = Syntax(
        pair.unified,
        "diff",
        theme="ansi_dark",
        background_color="default",
        word_wrap=True,
    )
    console.print(syntax)


def render_side_by_side(console: Console, pair: DiffPair) -> None:
    """Render a side-by-side table view using SequenceMatcher opcodes."""
    console.print(_pair_header(pair))
    if pair.similarity == 1.0 and not pair.unified:
        console.print("[dim]outputs are identical[/dim]")
        return

    table = Table(
        show_header=True,
        header_style="bold cyan",
        expand=True,
        show_lines=False,
        padding=(0, 1),
    )
    table.add_column("L#", style="dim", width=5, no_wrap=True, justify="right")
    table.add_column(pair.left_device, ratio=1, overflow="fold")
    table.add_column("R#", style="dim", width=5, no_wrap=True, justify="right")
    table.add_column(pair.right_device, ratio=1, overflow="fold")

    rows = _opcode_rows(pair)
    if not rows:
        console.print("[dim](no comparable lines)[/dim]")
        return

    for left_no, left_text, right_no, right_text, kind in rows:
        left_style, right_style = _row_styles(kind)
        table.add_row(
            "" if left_no is None else str(left_no),
            Text(left_text, style=left_style),
            "" if right_no is None else str(right_no),
            Text(right_text, style=right_style),
        )
    console.print(table)


def render_summary(console: Console, pairs: Sequence[DiffPair]) -> None:
    """Render an N x M overview table with similarity scores per pair."""
    if not pairs:
        console.print("[dim]no diff pairs to summarise[/dim]")
        return
    devices: list[str] = []
    for p in pairs:
        for name in (p.left_device, p.right_device):
            if name not in devices:
                devices.append(name)

    table = Table(
        title="diff summary (similarity, higher = more identical)",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("device", style="bold")
    for d in devices:
        table.add_column(d, justify="right")

    # Index for O(1) lookup of a similarity score regardless of which
    # device is "left" or "right" in the underlying pair.
    scores: dict[tuple[str, str], float] = {}
    for p in pairs:
        scores[(p.left_device, p.right_device)] = p.similarity
        scores[(p.right_device, p.left_device)] = p.similarity

    for row_dev in devices:
        cells: list[str] = [row_dev]
        for col_dev in devices:
            if row_dev == col_dev:
                cells.append("[dim]—[/dim]")
                continue
            score = scores.get((row_dev, col_dev))
            if score is None:
                cells.append("[dim]?[/dim]")
            else:
                cells.append(_format_similarity(score))
        table.add_row(*cells)
    console.print(table)


# ---------------------------------------------------------------------------
# helpers


def _pair_header(pair: DiffPair) -> Panel:
    title = (
        f"diff seq={pair.seq} command={pair.command!r} "
        f"({pair.left_device} vs {pair.right_device}, "
        f"similarity={pair.similarity:.2%})"
    )
    style = (
        "green"
        if pair.similarity == 1.0
        else "yellow"
        if pair.similarity >= 0.95
        else "red"
    )
    return Panel(title, border_style=style, expand=True)


def _row_styles(kind: str) -> tuple[str, str]:
    """Map a diff opcode tag to (left_style, right_style)."""
    if kind == "equal":
        return ("", "")
    if kind == "delete":
        return ("red", "dim")
    if kind == "insert":
        return ("dim", "green")
    if kind == "replace":
        return ("red", "green")
    return ("", "")


def _opcode_rows(
    pair: DiffPair,
) -> list[tuple[int | None, str, int | None, str, str]]:
    """Walk SequenceMatcher opcodes -> aligned per-line rows."""
    rows: list[tuple[int | None, str, int | None, str, str]] = []
    left = pair.left_lines
    right = pair.right_lines
    for tag, i1, i2, j1, j2 in pair.opcodes:
        if tag == "equal":
            for offset, line in enumerate(left[i1:i2]):
                rows.append(
                    (i1 + offset + 1, line, j1 + offset + 1, right[j1 + offset], "equal")
                )
        elif tag == "replace":
            # Pad shorter side with blanks so the indices stay honest.
            l_block = list(left[i1:i2])
            r_block = list(right[j1:j2])
            for k in range(max(len(l_block), len(r_block))):
                l_no = i1 + k + 1 if k < len(l_block) else None
                r_no = j1 + k + 1 if k < len(r_block) else None
                rows.append(
                    (
                        l_no,
                        l_block[k] if k < len(l_block) else "",
                        r_no,
                        r_block[k] if k < len(r_block) else "",
                        "replace",
                    )
                )
        elif tag == "delete":
            for offset, line in enumerate(left[i1:i2]):
                rows.append((i1 + offset + 1, line, None, "", "delete"))
        elif tag == "insert":
            for offset, line in enumerate(right[j1:j2]):
                rows.append((None, "", j1 + offset + 1, line, "insert"))
    return rows


def _format_similarity(score: float) -> str:
    """Color the similarity number to make scan-reading the matrix easy."""
    if score == 1.0:
        return f"[green]{score:.2%}[/green]"
    if score >= 0.95:
        return f"[yellow]{score:.2%}[/yellow]"
    return f"[red]{score:.2%}[/red]"
