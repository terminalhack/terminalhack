"""Per-device diff routes — picker form and comparison execution.

Two URLs ship today, both speaking HTML and JSON via content negotiation:

* ``GET /diff``           — render the picker (or return a JSON catalogue
  of sessions/devices/commands callers can use to build their own UI).
* ``GET /diff/compare``   — execute a comparison and return either an
  HTML page with the diff inline, or a structured JSON payload.

Why two endpoints
-----------------
Splitting the picker from the executor keeps the URLs *shareable*: a
support engineer can paste a ``/diff/compare?...`` link into chat and
the recipient lands directly on the diff. A single endpoint that
double-duties as form + result would either need POST (breaking
shareability) or have to special-case "no params yet" rendering, which
muddies the JSON shape.

What it can compare
-------------------
* **Same-session multi-device** — two or more devices in one session,
  for one command. Optional ``base_device`` produces N-1 fan-out
  pairs (everything compared against the reference); without it we
  emit all unordered pairs (N*(N-1)/2). The ``summary`` view always
  uses all-pairs because a similarity matrix only makes sense
  symmetric.
* **Cross-session two-device** — one device from each of two sessions,
  for any command picked from each side. Useful for "did the upgrade
  change anything?" workflows where the same hostname appears in two
  separate session captures.

Failure modes
-------------
* ``400`` for malformed parameters (wrong mode/device/command count,
  unknown view, invalid context window).
* ``404`` for unknown sessions, devices, or commands. We *do not*
  conflate "session not found" with "command not found in that
  session" — the operator gets the precise reason so they can fix
  the URL.
* ``200`` with an in-body ``error`` field for valid inputs that
  yielded no comparable slices (e.g., a device crashed before that
  command ran, so the slice is empty). The page still renders the
  form so the user can retry.

Path-traversal
--------------
Every log file is read through :func:`resolve_device_log_path`, the
same sandbox helper :mod:`._logs` exposes for the Sessions detail
page. Tampered ``log_path`` columns can never escape the configured
``sessions_dir``.
"""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response

from terminalhack.diff.compare import (
    DiffPair,
    all_pairs,
    compare_outputs,
    fanout_pairs,
)
from terminalhack.diff.extract import CommandSlice, extract_slices, find_slice
from terminalhack.errors import TerminalhackError
from terminalhack.storage import SessionIndex
from terminalhack.web.deps import get_session_index, require_auth
from terminalhack.web.routes._helpers import respond, wants_json
from terminalhack.web.routes._logs import resolve_device_log_path
from terminalhack.web.routes._session_view import shorten_id
from terminalhack.web.state import AppState

router = APIRouter(tags=["diff"])


# ---------------------------------------------------------------------------
# Public knobs
# ---------------------------------------------------------------------------

# Diff modes the picker exposes. ``same_session`` compares N devices
# inside one session; ``cross_session`` compares one device per session
# across two distinct sessions.
MODE_SAME_SESSION = "same_session"
MODE_CROSS_SESSION = "cross_session"
ALLOWED_MODES = (MODE_SAME_SESSION, MODE_CROSS_SESSION)

# View modes correspond directly to the renderers in
# :mod:`terminalhack.diff.render`. We re-implement the rendering in HTML
# (the Rich renderers are TTY-only) but share opcode/similarity data.
VIEW_UNIFIED = "unified"
VIEW_SIDE_BY_SIDE = "side_by_side"
VIEW_SUMMARY = "summary"
ALLOWED_VIEWS = (VIEW_UNIFIED, VIEW_SIDE_BY_SIDE, VIEW_SUMMARY)

# Cap on the unified-diff context window. ``difflib.unified_diff`` with
# ``n=10000`` on identical 1000-line outputs is fast, but pathological
# inputs (binary-ish output) plus a huge ``n`` produce HTML the browser
# struggles with. 50 is generous and matches the CLI default cap.
MIN_CONTEXT = 0
MAX_CONTEXT = 50
DEFAULT_CONTEXT = 3

# How many recent sessions to surface in the picker dropdown. The form
# is a server-rendered ``<select>`` (no JS framework required), so the
# list size matters for both HTML payload and the browser's first-paint
# cost. 100 covers a normal week of activity for a chatty operator.
PICKER_SESSION_LIMIT = 100


# ---------------------------------------------------------------------------
# Data shapes
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class _DiffSource:
    """One side of a diff: a session row plus its resolved log path.

    Bundled together because every error path (unknown session, missing
    log file, sandbox rejection) wants to surface the *device* and
    *session id* together, and passing a tuple around obscures intent.
    """

    session_id: str
    device: str
    log_path: Path
    slices: list[CommandSlice]


@dataclass(slots=True)
class _DiffResult:
    """Everything the template (or JSON caller) needs to render a result.

    Mutable so the builder can fill it in incrementally as it resolves
    sources. The dataclass converts to a plain dict at JSON time so we
    don't leak ``CommandSlice`` objects through the API.
    """

    mode: str
    view: str
    context: int
    pairs: list[DiffPair] = field(default_factory=list)
    summary_devices: list[str] = field(default_factory=list)
    summary_scores: dict[tuple[str, str], float] = field(default_factory=dict)
    error: str | None = None
    # The slice each pair was built from — handy when a command runs
    # for different durations on different devices and the operator
    # wants to see that metadata next to the diff.
    slice_metadata: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Helpers — catalogue (for the picker)
# ---------------------------------------------------------------------------


def _build_session_catalogue(
    index: SessionIndex,
    *,
    limit: int,
) -> list[dict[str, Any]]:
    """Return a list of ``{id, label, devices, commands}`` for the picker.

    The Sessions list endpoint already enriches sessions for table
    display, but the diff picker needs *commands per session* (so the
    dropdown can offer a list of comparable commands), which the table
    view never loads. Fetching ``get_session`` for every row is fine at
    ``limit=100`` and keeps the picker payload self-contained.
    """
    catalogue: list[dict[str, Any]] = []
    for row in index.list_sessions(limit=limit):
        sid = row.get("id", "")
        full = index.get_session(sid)
        if full is None:
            # Race with deletion — skip rather than 500.
            continue
        devices = [
            d.get("device", "")
            for d in index.list_devices(sid)
            if d.get("device")
        ]
        catalogue.append(
            {
                "id": sid,
                "id_short": shorten_id(sid, started_at=full.get("started_at")),
                "label": full.get("label", "") or "(unlabelled)",
                "started_at": full.get("started_at"),
                "devices": devices,
                "commands": list(full.get("commands") or []),
            }
        )
    return catalogue


# ---------------------------------------------------------------------------
# Helpers — source resolution (the part most likely to 4xx)
# ---------------------------------------------------------------------------


def _load_source(
    state: AppState,
    index: SessionIndex,
    *,
    session_id: str,
    device: str,
) -> _DiffSource:
    """Resolve one (session, device) into a slice list, or raise HTTP."""
    if index.get_session(session_id) is None:
        raise HTTPException(
            status_code=404,
            detail=f"unknown session {session_id!r}",
        )
    devices = index.list_devices(session_id)
    target = next((d for d in devices if d.get("device") == device), None)
    if target is None:
        raise HTTPException(
            status_code=404,
            detail=f"unknown device {device!r} in session {session_id!r}",
        )
    log_path = resolve_device_log_path(state, target.get("log_path", ""))
    if log_path is None or not log_path.is_file():
        raise HTTPException(
            status_code=404,
            detail=(
                f"log file for {device!r} in session {session_id!r} "
                "is not available"
            ),
        )
    try:
        slices = extract_slices(log_path)
    except TerminalhackError as exc:
        # ``extract_slices`` only raises on unreadable bytes / invalid
        # caps; surface as 404 because there's no data to diff.
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc
    return _DiffSource(
        session_id=session_id,
        device=device,
        log_path=log_path,
        slices=slices,
    )


def _pick_slice(
    source: _DiffSource,
    *,
    command: str | None,
    command_seq: int | None,
) -> CommandSlice:
    """Return the slice matching ``command``/``command_seq`` or 404."""
    found = find_slice(source.slices, seq=command_seq, command=command)
    if found is None:
        # Distinct messages so the operator can tell which input was wrong.
        if command_seq is not None:
            detail = (
                f"no command at seq={command_seq} on device "
                f"{source.device!r} (session {source.session_id!r})"
            )
        elif command is not None:
            detail = (
                f"command {command!r} not found on device "
                f"{source.device!r} (session {source.session_id!r})"
            )
        else:
            detail = (
                f"device {source.device!r} (session {source.session_id!r}) "
                "has no recorded commands"
            )
        raise HTTPException(status_code=404, detail=detail)
    return found


# ---------------------------------------------------------------------------
# Helpers — diff result assembly
# ---------------------------------------------------------------------------


def _slice_metadata(
    *,
    device: str,
    slice_: CommandSlice,
    session_id: str,
) -> dict[str, Any]:
    """Project a :class:`CommandSlice` into a JSON-friendly dict."""
    return {
        "session_id": session_id,
        "device": device,
        "seq": slice_.seq,
        "command": slice_.command,
        "started_at": slice_.started_at,
        "ended_at": slice_.ended_at,
        "duration_seconds": slice_.duration_seconds,
        "truncated": slice_.truncated,
        "error": slice_.error,
        "line_count": len(slice_.output.splitlines()),
    }


def _build_summary_matrix(
    pairs: Sequence[DiffPair],
) -> tuple[list[str], dict[tuple[str, str], float]]:
    """Walk every pair and build a (devices, score-lookup) tuple.

    Devices are listed in first-seen order so the matrix matches the
    user's reading order in the picker. Scores are stored both ways
    around so the renderer can do an O(1) lookup regardless of which
    device was "left" in the underlying ``DiffPair``.
    """
    devices: list[str] = []
    for p in pairs:
        for name in (p.left_device, p.right_device):
            if name not in devices:
                devices.append(name)
    scores: dict[tuple[str, str], float] = {}
    for p in pairs:
        scores[(p.left_device, p.right_device)] = p.similarity
        scores[(p.right_device, p.left_device)] = p.similarity
    return devices, scores


def _parse_optional_int_query(value: str | None, *, name: str) -> int | None:
    """Parse optional numeric form fields, treating blank HTML values as omitted."""
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    try:
        parsed = int(stripped)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"?{name}= must be a non-negative integer",
        ) from exc
    if parsed < 0:
        raise HTTPException(
            status_code=400,
            detail=f"?{name}= must be a non-negative integer",
        )
    return parsed


def _build_same_session_result(
    *,
    state: AppState,
    index: SessionIndex,
    session_id: str,
    devices: Sequence[str],
    base_device: str | None,
    command: str | None,
    command_seq: int | None,
    view: str,
    context: int,
) -> _DiffResult:
    """Compare 2+ devices within one session for a single command."""
    if len(devices) < 2:
        raise HTTPException(
            status_code=400,
            detail=(
                "same-session diff needs at least two devices "
                "(use ?devices=A&devices=B...)"
            ),
        )
    if len(set(devices)) != len(devices):
        raise HTTPException(
            status_code=400,
            detail="duplicate device names are not allowed",
        )
    if base_device is not None and base_device not in devices:
        raise HTTPException(
            status_code=400,
            detail=(
                f"base_device {base_device!r} must appear in the "
                "devices list"
            ),
        )

    sources = [
        _load_source(
            state,
            index,
            session_id=session_id,
            device=d,
        )
        for d in devices
    ]
    slices = [
        _pick_slice(s, command=command, command_seq=command_seq)
        for s in sources
    ]

    # Same-session diffs require a consistent seq so ``compare_outputs``
    # accepts the pair. If the operator picked by command text we must
    # verify each device's seq matches; mismatches mean the same command
    # ran in different positions on different devices and a textual
    # "diff this command" comparison would be misleading.
    if command_seq is None:
        seqs = {s.seq for s in slices}
        if len(seqs) > 1:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"command {command!r} ran at different sequence "
                    f"positions across devices ({sorted(seqs)}); "
                    "use command_seq= to disambiguate"
                ),
            )

    paired: list[tuple[str, CommandSlice]] = list(zip(devices, slices, strict=True))
    metadata = [
        _slice_metadata(
            device=src.device,
            slice_=sl,
            session_id=src.session_id,
        )
        for src, sl in zip(sources, slices, strict=True)
    ]

    if view == VIEW_SUMMARY:
        # Summary always wants every pair so the matrix is symmetric.
        pairs = all_pairs(paired, context=context)
    elif base_device is not None:
        base_idx = devices.index(base_device)
        base_pair = paired[base_idx]
        others = [p for i, p in enumerate(paired) if i != base_idx]
        pairs = fanout_pairs(
            base_pair[0],
            base_pair[1],
            others,
            context=context,
        )
    else:
        pairs = all_pairs(paired, context=context)

    summary_devices, summary_scores = (
        _build_summary_matrix(pairs)
        if view == VIEW_SUMMARY
        else ([], {})
    )

    return _DiffResult(
        mode=MODE_SAME_SESSION,
        view=view,
        context=context,
        pairs=pairs,
        summary_devices=summary_devices,
        summary_scores=summary_scores,
        slice_metadata=metadata,
    )


def _build_cross_session_result(
    *,
    state: AppState,
    index: SessionIndex,
    left_session_id: str,
    left_device: str,
    left_command: str | None,
    left_command_seq: int | None,
    right_session_id: str,
    right_device: str,
    right_command: str | None,
    right_command_seq: int | None,
    view: str,
    context: int,
) -> _DiffResult:
    """Compare exactly one device per session, across two sessions."""
    if view == VIEW_SUMMARY:
        # A "matrix" of one cell isn't useful and the renderer would
        # collapse to a 2x2 with both off-diagonal cells holding the
        # same number. Reject early so the UI can hide the option.
        raise HTTPException(
            status_code=400,
            detail="summary view is not meaningful for cross-session diffs",
        )

    left = _load_source(
        state,
        index,
        session_id=left_session_id,
        device=left_device,
    )
    right = _load_source(
        state,
        index,
        session_id=right_session_id,
        device=right_device,
    )

    left_slice = _pick_slice(
        left,
        command=left_command,
        command_seq=left_command_seq,
    )
    right_slice = _pick_slice(
        right,
        command=right_command,
        command_seq=right_command_seq,
    )

    if left_slice.seq != right_slice.seq:
        # ``compare_outputs`` enforces this same invariant. We catch it
        # here to give a domain-specific message: in cross-session
        # mode the seq mismatch is the *expected* case for picking by
        # text, so we re-write the slice to share a seq before diffing.
        # Concretely: re-frame both slices to seq=0, command=left_slice.command
        # so the comparator accepts them. This keeps the rest of the
        # pipeline unchanged.
        left_slice = CommandSlice(
            seq=0,
            command=left_slice.command,
            output=left_slice.output,
            started_at=left_slice.started_at,
            ended_at=left_slice.ended_at,
            duration_seconds=left_slice.duration_seconds,
            truncated=left_slice.truncated,
            error=left_slice.error,
        )
        right_slice = CommandSlice(
            seq=0,
            command=right_slice.command,
            output=right_slice.output,
            started_at=right_slice.started_at,
            ended_at=right_slice.ended_at,
            duration_seconds=right_slice.duration_seconds,
            truncated=right_slice.truncated,
            error=right_slice.error,
        )

    pair = compare_outputs(
        left_device=f"{left_device}@{shorten_id(left_session_id)}",
        left=left_slice,
        right_device=f"{right_device}@{shorten_id(right_session_id)}",
        right=right_slice,
        context=context,
    )

    metadata = [
        _slice_metadata(
            device=left_device,
            slice_=left_slice,
            session_id=left_session_id,
        ),
        _slice_metadata(
            device=right_device,
            slice_=right_slice,
            session_id=right_session_id,
        ),
    ]

    return _DiffResult(
        mode=MODE_CROSS_SESSION,
        view=view,
        context=context,
        pairs=[pair],
        slice_metadata=metadata,
    )


def _build_bulk_cross_session_result(
    *,
    state: AppState,
    index: SessionIndex,
    left_session_id: str,
    right_session_id: str,
    view: str,
    context: int,
) -> _DiffResult:
    """Compare all common devices between two sessions by comparing their full logs."""
    if view == VIEW_SUMMARY:
        raise HTTPException(
            status_code=400,
            detail="summary view is not meaningful for cross-session diffs",
        )

    left_session = index.get_session(left_session_id)
    right_session = index.get_session(right_session_id)
    if left_session is None:
        raise HTTPException(status_code=404, detail=f"unknown left session {left_session_id!r}")
    if right_session is None:
        raise HTTPException(status_code=404, detail=f"unknown right session {right_session_id!r}")

    left_devices = {str(d["device"]) for d in index.list_devices(left_session_id) if d.get("device")}
    right_devices = {
        str(d["device"]) for d in index.list_devices(right_session_id) if d.get("device")
    }
    common_devices = sorted(left_devices & right_devices)

    if not common_devices:
        return _DiffResult(
            mode=MODE_CROSS_SESSION,
            view=view,
            context=context,
            pairs=[],
            slice_metadata=[],
            error="No common devices found between these two sessions.",
        )

    pairs = []
    metadata = []

    for device in common_devices:
        left_target = next(d for d in index.list_devices(left_session_id) if d.get("device") == device)
        right_target = next(d for d in index.list_devices(right_session_id) if d.get("device") == device)
        
        left_path = resolve_device_log_path(state, left_target.get("log_path", ""))
        right_path = resolve_device_log_path(state, right_target.get("log_path", ""))
        
        left_output = ""
        right_output = ""
        if left_path and left_path.is_file():
            with suppress(Exception):
                left_output = left_path.read_text(encoding="utf-8", errors="replace")
        if right_path and right_path.is_file():
            with suppress(Exception):
                right_output = right_path.read_text(encoding="utf-8", errors="replace")

        left_slice = CommandSlice(
            seq=0,
            command="Full Log",
            output=left_output,
            started_at=left_session.get("started_at") or "",
            ended_at=left_session.get("ended_at") or "",
            duration_seconds=0.0,
            truncated=False,
            error=None,
        )
        right_slice = CommandSlice(
            seq=0,
            command="Full Log",
            output=right_output,
            started_at=right_session.get("started_at") or "",
            ended_at=right_session.get("ended_at") or "",
            duration_seconds=0.0,
            truncated=False,
            error=None,
        )

        pair = compare_outputs(
            left_device=f"{device}@{shorten_id(left_session_id)}",
            left=left_slice,
            right_device=f"{device}@{shorten_id(right_session_id)}",
            right=right_slice,
            context=context,
        )
        pairs.append(pair)
        
        metadata.append(_slice_metadata(device=device, slice_=left_slice, session_id=left_session_id))
        metadata.append(_slice_metadata(device=device, slice_=right_slice, session_id=right_session_id))

    return _DiffResult(
        mode=MODE_CROSS_SESSION,
        view=view,
        context=context,
        pairs=pairs,
        slice_metadata=metadata,
    )


# ---------------------------------------------------------------------------
# Helpers — HTML projection of pairs (template-friendly)
# ---------------------------------------------------------------------------


def _project_pair_for_html(pair: DiffPair) -> dict[str, Any]:
    """Convert a :class:`DiffPair` into a template-render-ready dict.

    The template gets pre-classified lines (for both unified and
    side-by-side views) so the Jinja side stays free of opcode logic.
    All Python complexity around ``difflib`` opcodes lives in this
    function, where it's easy to test in isolation.
    """
    unified_lines = _classify_unified(pair.unified)
    side_rows = _opcode_rows(pair)
    return {
        "left_device": pair.left_device,
        "right_device": pair.right_device,
        "command": pair.command,
        "seq": pair.seq,
        "similarity": pair.similarity,
        "similarity_pct": f"{pair.similarity * 100:.2f}%",
        "identical": pair.similarity == 1.0 and not pair.unified,
        "unified_text": pair.unified,
        "unified_lines": unified_lines,
        "side_rows": side_rows,
    }


def _classify_unified(unified: str) -> list[dict[str, str]]:
    """Tag each unified-diff line with a CSS class for ``app.css``.

    We map the leading character to one of three classes the stylesheet
    already defines (``diff-add`` / ``diff-del`` / ``diff-ctx``) plus
    plain header lines (``--- ...`` / ``+++ ...`` / ``@@ ...``) which
    get their own subdued styling.
    """
    rows: list[dict[str, str]] = []
    for line in unified.splitlines():
        if not line:
            rows.append({"cls": "", "text": ""})
            continue
        first = line[0]
        if line.startswith("+++") or line.startswith("---") or line.startswith("@@"):
            rows.append({"cls": "diff-header", "text": line})
        elif first == "+":
            rows.append({"cls": "diff-add", "text": line})
        elif first == "-":
            rows.append({"cls": "diff-del", "text": line})
        else:
            rows.append({"cls": "diff-ctx", "text": line})
    return rows


def _opcode_rows(pair: DiffPair) -> list[dict[str, Any]]:
    """Walk SequenceMatcher opcodes into aligned per-line table rows.

    Mirrors the structure of :func:`terminalhack.diff.render._opcode_rows`
    but emits dicts the template can render with no helpers.
    """
    rows: list[dict[str, Any]] = []
    left = pair.left_lines
    right = pair.right_lines
    for tag, i1, i2, j1, j2 in pair.opcodes:
        if tag == "equal":
            for offset, line in enumerate(left[i1:i2]):
                rows.append(
                    {
                        "kind": "equal",
                        "left_no": i1 + offset + 1,
                        "left": line,
                        "right_no": j1 + offset + 1,
                        "right": right[j1 + offset],
                    }
                )
        elif tag == "replace":
            l_block = list(left[i1:i2])
            r_block = list(right[j1:j2])
            for k in range(max(len(l_block), len(r_block))):
                l_no = i1 + k + 1 if k < len(l_block) else None
                r_no = j1 + k + 1 if k < len(r_block) else None
                rows.append(
                    {
                        "kind": "replace",
                        "left_no": l_no,
                        "left": l_block[k] if k < len(l_block) else "",
                        "right_no": r_no,
                        "right": r_block[k] if k < len(r_block) else "",
                    }
                )
        elif tag == "delete":
            for offset, line in enumerate(left[i1:i2]):
                rows.append(
                    {
                        "kind": "delete",
                        "left_no": i1 + offset + 1,
                        "left": line,
                        "right_no": None,
                        "right": "",
                    }
                )
        elif tag == "insert":
            for offset, line in enumerate(right[j1:j2]):
                rows.append(
                    {
                        "kind": "insert",
                        "left_no": None,
                        "left": "",
                        "right_no": j1 + offset + 1,
                        "right": line,
                    }
                )
    return rows


def _result_to_template_payload(result: _DiffResult) -> dict[str, Any]:
    """Convert a :class:`_DiffResult` into a render-ready dict."""
    return {
        "mode": result.mode,
        "view": result.view,
        "context": result.context,
        "pairs": [_project_pair_for_html(p) for p in result.pairs],
        "summary": {
            "devices": result.summary_devices,
            "rows": [
                {
                    "device": row_dev,
                    "cells": [
                        _summary_cell(
                            row_dev,
                            col_dev,
                            result.summary_scores,
                        )
                        for col_dev in result.summary_devices
                    ],
                }
                for row_dev in result.summary_devices
            ],
        },
        "slice_metadata": result.slice_metadata,
    }


def _summary_cell(
    row: str,
    col: str,
    scores: dict[tuple[str, str], float],
) -> dict[str, Any]:
    """Project one summary-matrix cell with similarity + a CSS class."""
    if row == col:
        return {"text": "—", "cls": "diff-cell-self"}
    score = scores.get((row, col))
    if score is None:
        return {"text": "?", "cls": "diff-cell-missing"}
    if score == 1.0:
        cls = "diff-cell-equal"
    elif score >= 0.95:
        cls = "diff-cell-near"
    else:
        cls = "diff-cell-far"
    return {"text": f"{score * 100:.2f}%", "cls": cls}


def _result_to_json_payload(result: _DiffResult) -> dict[str, Any]:
    """Convert a :class:`_DiffResult` into a JSON-friendly dict.

    Distinct from the HTML projection because JSON callers (CI, scripts)
    want raw line lists, not pre-classified dicts wrapped in template
    helpers. Keeping the two shapes apart prevents the HTML-only
    classification fields from leaking into automation surfaces, where
    they would only be confusing.
    """
    return {
        "mode": result.mode,
        "view": result.view,
        "context": result.context,
        "pairs": [
            {
                "left_device": p.left_device,
                "right_device": p.right_device,
                "seq": p.seq,
                "command": p.command,
                "similarity": p.similarity,
                "unified": p.unified,
                "left_lines": list(p.left_lines),
                "right_lines": list(p.right_lines),
                "opcodes": [list(op) for op in p.opcodes],
            }
            for p in result.pairs
        ],
        "summary": {
            "devices": result.summary_devices,
            "scores": [
                {"left": left, "right": right, "similarity": s}
                for (left, right), s in result.summary_scores.items()
            ],
        },
        "slice_metadata": result.slice_metadata,
        "error": result.error,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get("/diff", response_class=Response)
async def diff_index(
    request: Request,
    state: AppState = Depends(require_auth),
    index: SessionIndex = Depends(get_session_index),
    limit: int = Query(
        PICKER_SESSION_LIMIT,
        ge=1,
        le=500,
        description="Maximum number of recent sessions to surface in the picker.",
    ),
) -> Response:
    """Render the diff picker (no comparison performed yet)."""
    catalogue = _build_session_catalogue(index, limit=limit)
    return respond(
        request,
        template="diff.html",
        nav="diff",
        title="Diff",
        html_context={
            "sessions": catalogue,
            "modes": ALLOWED_MODES,
            "views": ALLOWED_VIEWS,
            "default_mode": MODE_SAME_SESSION,
            "default_view": VIEW_UNIFIED,
            "default_context": DEFAULT_CONTEXT,
            "max_context": MAX_CONTEXT,
            "result": None,
            "form": _empty_form_state(),
        },
        json_payload={
            "sessions": catalogue,
            "modes": list(ALLOWED_MODES),
            "views": list(ALLOWED_VIEWS),
            "defaults": {
                "mode": MODE_SAME_SESSION,
                "view": VIEW_UNIFIED,
                "context": DEFAULT_CONTEXT,
            },
        },
    )


@router.get("/diff/compare", response_class=Response)
async def diff_compare(
    request: Request,
    state: AppState = Depends(require_auth),
    index: SessionIndex = Depends(get_session_index),
    mode: str = Query(
        MODE_SAME_SESSION,
        description=(
            f"Diff mode. One of: {', '.join(ALLOWED_MODES)}."
        ),
    ),
    view: str = Query(
        VIEW_UNIFIED,
        description=(
            f"View mode. One of: {', '.join(ALLOWED_VIEWS)}."
        ),
    ),
    context: int = Query(
        DEFAULT_CONTEXT,
        ge=MIN_CONTEXT,
        le=MAX_CONTEXT,
        description="Unified-diff context window in lines.",
    ),
    # Same-session params
    session_id: str | None = Query(
        None,
        description=(
            "Session id (left session for cross-session mode, the only "
            "session for same-session mode)."
        ),
    ),
    devices: list[str] | None = Query(
        None,
        description=(
            "Devices to compare (same-session mode). Repeat the param: "
            "?devices=A&devices=B&devices=C. For cross-session mode, "
            "supply exactly one value."
        ),
    ),
    devices_csv: str | None = Query(
        None,
        description=(
            "Convenience alias for ``devices``: a single comma-separated "
            "string (``?devices_csv=A,B,C``). Used by the HTML picker form "
            "when JavaScript is disabled, and accepted from automation "
            "callers as a more ergonomic alternative to repeating the "
            "``devices`` param. ``devices`` (the multi-param form) wins "
            "when both are provided."
        ),
    ),
    base_device: str | None = Query(
        None,
        description=(
            "Optional reference device (same-session mode). When set, "
            "compares everything else against this device (fan-out). "
            "Without it we emit every unordered pair (all-pairs)."
        ),
    ),
    command: str | None = Query(
        None,
        description=(
            "Exact command text to compare. Required unless command_seq "
            "is given."
        ),
    ),
    command_seq: str | None = Query(
        None,
        description=(
            "Comparable by command sequence number instead of text. "
            "Useful when the same command appears multiple times. Blank HTML "
            "form values are treated as omitted."
        ),
    ),
    # Cross-session params
    right_session_id: str | None = Query(
        None,
        description=(
            "Right-side session id (cross-session mode only)."
        ),
    ),
    right_device: str | None = Query(
        None,
        description=(
            "Device on the right session (cross-session mode only)."
        ),
    ),
    right_command: str | None = Query(
        None,
        description=(
            "Optional override for the right-side command. Defaults to "
            "the value of ``command`` if not supplied."
        ),
    ),
    right_command_seq: str | None = Query(
        None,
        description=(
            "Optional override for the right-side command_seq. "
            "Defaults to the value of ``command_seq`` if not supplied. Blank "
            "HTML form values are treated as omitted."
        ),
    ),
) -> Response:
    """Execute a comparison and render either HTML (with picker) or JSON."""
    parsed_command_seq = _parse_optional_int_query(command_seq, name="command_seq")
    parsed_right_command_seq = _parse_optional_int_query(
        right_command_seq, name="right_command_seq",
    )
    resolved_devices: list[str] = []
    status_code = 200
    try:
        if mode not in ALLOWED_MODES:
            raise HTTPException(
                status_code=400,
                detail=f"unknown mode {mode!r}; allowed: {ALLOWED_MODES}",
            )
        if view not in ALLOWED_VIEWS:
            raise HTTPException(
                status_code=400,
                detail=f"unknown view {view!r}; allowed: {ALLOWED_VIEWS}",
            )
        # Merge devices and devices_csv. The multi-param form wins when both
        # are supplied (it's the more explicit shape); otherwise we split the
        # CSV on commas, drop blanks, and treat the result as the device
        # list. Whitespace is trimmed because the HTML form lets users type
        # ``core1, core2`` with friendly spacing.
        if devices:
            resolved_devices = list(devices)
        elif devices_csv:
            resolved_devices = [
                part.strip()
                for part in devices_csv.split(",")
                if part.strip()
            ]
        else:
            resolved_devices = []

        # ?devices= や ?right_device=, ?command= が一切指定されていない場合は
        # バルク・クロスセッション・ディフモードとして処理する
        is_bulk_cross = (
            mode == MODE_CROSS_SESSION
            and not right_device
            and not resolved_devices
        )

        if not is_bulk_cross and command is None and parsed_command_seq is None:
            raise HTTPException(
                status_code=400,
                detail="either ?command= or ?command_seq= is required",
            )

        if not session_id:
            raise HTTPException(
                status_code=400,
                detail="?session_id= is required",
            )

        if mode == MODE_SAME_SESSION:
            result = _build_same_session_result(
                state=state,
                index=index,
                session_id=session_id,
                devices=resolved_devices,
                base_device=base_device,
                command=command,
                command_seq=parsed_command_seq,
                view=view,
                context=context,
            )
        elif is_bulk_cross:
            if not right_session_id:
                raise HTTPException(
                    status_code=400,
                    detail="cross-session mode needs ?right_session_id=",
                )
            result = _build_bulk_cross_session_result(
                state=state,
                index=index,
                left_session_id=session_id,
                right_session_id=right_session_id,
                view=view,
                context=context,
            )
        else:
            if not right_session_id or not right_device:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "cross-session mode needs ?right_session_id= and "
                        "?right_device="
                    ),
                )
            if not resolved_devices:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "cross-session mode needs ?devices=<left-device> "
                        "(exactly one)"
                    ),
                )
            if len(resolved_devices) != 1:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "cross-session mode takes exactly one ?devices= "
                        f"value (got {len(resolved_devices)})"
                    ),
                )
            result = _build_cross_session_result(
                state=state,
                index=index,
                left_session_id=session_id,
                left_device=resolved_devices[0],
                left_command=command,
                left_command_seq=parsed_command_seq,
                right_session_id=right_session_id,
                right_device=right_device,
                right_command=right_command or command,
                right_command_seq=(
                    parsed_right_command_seq
                    if parsed_right_command_seq is not None
                    else parsed_command_seq
                ),
                view=view,
                context=context,
            )
    except HTTPException as exc:
        if wants_json(request):
            raise
        result = _DiffResult(
            mode=mode,
            view=view,
            context=context,
            error=exc.detail,
        )
        status_code = exc.status_code

    catalogue = _build_session_catalogue(
        index, limit=PICKER_SESSION_LIMIT,
    )
    template_result = _result_to_template_payload(result)
    json_result = _result_to_json_payload(result)

    return respond(
        request,
        template="diff.html",
        nav="diff",
        title=f"Diff · {result.view}",
        html_context={
            "sessions": catalogue,
            "modes": ALLOWED_MODES,
            "views": ALLOWED_VIEWS,
            "default_mode": MODE_SAME_SESSION,
            "default_view": VIEW_UNIFIED,
            "default_context": DEFAULT_CONTEXT,
            "max_context": MAX_CONTEXT,
            "result": template_result,
            "form": _form_state_from_query(
                mode=mode,
                view=view,
                context=context,
                session_id=session_id,
                devices=resolved_devices,
                base_device=base_device,
                command=command,
                command_seq=parsed_command_seq,
                right_session_id=right_session_id,
                right_device=right_device,
                right_command=right_command,
                right_command_seq=parsed_right_command_seq,
            ),
        },
        json_payload=json_result,
        status_code=status_code,
    )


# ---------------------------------------------------------------------------
# Helpers — picker form state pre-fill
# ---------------------------------------------------------------------------


def _empty_form_state() -> dict[str, Any]:
    """Default values for the picker form on the ``/diff`` landing page."""
    return {
        "mode": MODE_SAME_SESSION,
        "view": VIEW_UNIFIED,
        "context": DEFAULT_CONTEXT,
        "session_id": "",
        "devices": [],
        "base_device": "",
        "command": "",
        "command_seq": "",
        "right_session_id": "",
        "right_device": "",
        "right_command": "",
        "right_command_seq": "",
    }


def _form_state_from_query(
    *,
    mode: str,
    view: str,
    context: int,
    session_id: str | None,
    devices: Sequence[str],
    base_device: str | None,
    command: str | None,
    command_seq: int | None,
    right_session_id: str | None,
    right_device: str | None,
    right_command: str | None,
    right_command_seq: int | None,
) -> dict[str, Any]:
    """Echo the request's parameters back into the form for re-edit."""
    return {
        "mode": mode,
        "view": view,
        "context": context,
        "session_id": session_id or "",
        "devices": list(devices),
        "base_device": base_device or "",
        "command": command or "",
        "command_seq": "" if command_seq is None else str(command_seq),
        "right_session_id": right_session_id or "",
        "right_device": right_device or "",
        "right_command": right_command or "",
        "right_command_seq": (
            "" if right_command_seq is None else str(right_command_seq)
        ),
    }
