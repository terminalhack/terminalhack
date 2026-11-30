"""Inter-device output diffing.

This subpackage compares the captured output of the same command across
multiple devices in a single session. It works directly off of the raw
on-disk session logs written by :class:`terminalhack.storage.LogStorageSink`,
so the SQLite index is only used to discover *which* log files belong to
which (session, device).

Public surface (re-exported below):

* :class:`CommandSlice` / :func:`extract_slices` / :func:`find_slice` -
  parse a device log file into per-command outputs.
* :class:`DiffPair` / :func:`compare_outputs` / :func:`fanout_pairs` /
  :func:`all_pairs` - build line-level diffs between command outputs.
* :func:`render_unified` / :func:`render_side_by_side` /
  :func:`render_summary` - present diffs as Rich-formatted views in the
  CLI (and TUI in a follow-up).

The modules under this package are deliberately pure (no I/O beyond
:mod:`pathlib`) so they are easy to unit-test and reuse from the TUI
later.
"""

from terminalhack.diff.compare import (
    DiffPair,
    all_pairs,
    compare_outputs,
    fanout_pairs,
)
from terminalhack.diff.extract import (
    DEFAULT_MAX_BYTES,
    CommandSlice,
    extract_slices,
    find_slice,
)
from terminalhack.diff.render import (
    render_side_by_side,
    render_summary,
    render_unified,
)

__all__ = [
    "DEFAULT_MAX_BYTES",
    "CommandSlice",
    "DiffPair",
    "all_pairs",
    "compare_outputs",
    "extract_slices",
    "fanout_pairs",
    "find_slice",
    "render_side_by_side",
    "render_summary",
    "render_unified",
]
