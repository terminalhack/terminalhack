"""Pure-Python comparison helpers built on :mod:`difflib`.

Splitting comparison from rendering keeps tests fast (no Rich console)
and lets future surfaces (e.g. JSON exports for CI) reuse the same logic.

A :class:`DiffPair` represents the full delta between *one* command slice
on two devices: opcodes for line-by-line side-by-side rendering, the
unified diff text, and a similarity score so callers can highlight the
"most different" pairs first.
"""

from __future__ import annotations

import difflib
from collections.abc import Sequence
from dataclasses import dataclass

from terminalhack.diff.extract import CommandSlice


@dataclass(slots=True, frozen=True)
class DiffPair:
    """Holds the comparison between two command slices."""

    left_device: str
    right_device: str
    seq: int
    command: str
    left_lines: tuple[str, ...]
    right_lines: tuple[str, ...]
    unified: str
    similarity: float
    opcodes: tuple[tuple[str, int, int, int, int], ...]


def compare_outputs(
    *,
    left_device: str,
    left: CommandSlice,
    right_device: str,
    right: CommandSlice,
    context: int = 3,
) -> DiffPair:
    """Compare two command slices and return a :class:`DiffPair`.

    The slices must logically represent the *same* command (we only check
    that the seq matches; callers are responsible for choosing comparable
    slices). ``context`` controls the unified-diff context window in
    lines.
    """
    if context < 0:
        raise ValueError("context must be >= 0")
    if left.seq != right.seq:
        raise ValueError(
            f"refusing to diff non-comparable slices: "
            f"{left.seq=} vs {right.seq=}"
        )

    left_lines = _split_lines(left.output)
    right_lines = _split_lines(right.output)
    matcher = difflib.SequenceMatcher(a=left_lines, b=right_lines, autojunk=False)
    similarity = matcher.ratio()
    opcodes = tuple(matcher.get_opcodes())

    unified = "\n".join(
        difflib.unified_diff(
            left_lines,
            right_lines,
            fromfile=f"{left_device}: {left.command}",
            tofile=f"{right_device}: {right.command}",
            lineterm="",
            n=context,
        )
    )

    return DiffPair(
        left_device=left_device,
        right_device=right_device,
        seq=left.seq,
        command=left.command,
        left_lines=tuple(left_lines),
        right_lines=tuple(right_lines),
        unified=unified,
        similarity=similarity,
        opcodes=opcodes,
    )


def fanout_pairs(
    base_device: str,
    base_slice: CommandSlice,
    others: Sequence[tuple[str, CommandSlice]],
    *,
    context: int = 3,
) -> list[DiffPair]:
    """Build N-1 diff pairs where ``base`` is the reference output."""
    pairs: list[DiffPair] = []
    for name, slice_ in others:
        pairs.append(
            compare_outputs(
                left_device=base_device,
                left=base_slice,
                right_device=name,
                right=slice_,
                context=context,
            )
        )
    return pairs


def all_pairs(
    devices: Sequence[tuple[str, CommandSlice]],
    *,
    context: int = 3,
) -> list[DiffPair]:
    """Generate every unordered pair (i,j) for ``i < j``."""
    pairs: list[DiffPair] = []
    n = len(devices)
    for i in range(n):
        for j in range(i + 1, n):
            li, ls = devices[i]
            rj, rs = devices[j]
            pairs.append(
                compare_outputs(
                    left_device=li,
                    left=ls,
                    right_device=rj,
                    right=rs,
                    context=context,
                )
            )
    return pairs


def _split_lines(text: str) -> list[str]:
    """Split keeping empty trailing lines, but drop the implicit final empty.

    ``"a\\nb\\n".splitlines()`` returns ``["a", "b"]`` which is exactly
    what we want for diffs. Output strings written by the log writer
    always end in a newline (we appended one if missing), so a trailing
    empty line is *not* meaningful and would only inflate diffs.
    """
    return text.splitlines()
