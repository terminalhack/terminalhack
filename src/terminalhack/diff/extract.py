"""Per-command output extraction from on-disk device logs.

The :class:`~terminalhack.storage.log_writer.LogStorageSink` writes a
single text file per (session, device) interleaving three kinds of lines:

* ``[ISO8601][cmd] $ <command>``   - command boundary (start)
* ``[ISO8601][meta] command end ...`` - command boundary (end)
* raw output (no bracket prefix, ANSI already stripped)

This module reads such a file and reconstructs an ordered list of
:class:`CommandSlice` instances. Slices are deliberately conservative:

* No ANSI re-stripping (the sink already did it; double work would mask
  bugs there).
* Output preserves line ordering and trailing newlines exactly so diffs
  reflect what an operator actually saw.
* Bytes that arrived after the last ``command end`` marker are dropped
  (likely a crash mid-execution; we surface the slice's ``truncated``
  flag so the caller knows).

The format is intentionally simple - if you want fancier metadata you
should consult :class:`~terminalhack.storage.index.SessionIndex` instead.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from terminalhack.errors import TerminalhackError

# Same delimiter shape as ``LogStorageSink._write_line``: an ISO timestamp
# inside the first bracket and a known "kind" inside the second. We tolerate
# any non-``]`` content in the timestamp so future timezone changes are
# forward compatible.
_META_LINE_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\]\[(?P<kind>meta|cmd|error)\]\s(?P<body>.*)$"
)
_CMD_BODY_RE = re.compile(r"^\$\s(?P<cmd>.*)$")
# ``command end (1.23s)``, optionally followed by ``ERROR: msg`` and/or
# ``[truncated]``. Error messages can contain spaces but never the literal
# string `` [truncated]`` (which is appended last, separately).
_END_BODY_RE = re.compile(
    r"^command end \((?P<dur>[0-9]+(?:\.[0-9]+)?)s\)"
    r"(?: ERROR: (?P<err>.+?))?"
    r"(?P<trunc> \[truncated\])?$"
)

# Cap per-slice output to avoid pathological memory usage when diffing.
# 10 MiB easily covers a full ``show tech-support`` from a chassis switch
# while staying well under typical heap budgets.
DEFAULT_MAX_BYTES = 10 * 1024 * 1024


@dataclass(slots=True, frozen=True)
class CommandSlice:
    """One command's worth of captured output from a device log."""

    seq: int
    command: str
    output: str
    started_at: str
    ended_at: str | None = None
    duration_seconds: float | None = None
    truncated: bool = False
    error: str | None = None


@dataclass(slots=True)
class _OpenSlice:
    """Mutable accumulator used while we walk a log; converted to CommandSlice."""

    seq: int
    command: str
    started_at: str
    lines: list[str] = field(default_factory=list)
    bytes_so_far: int = 0
    overflowed: bool = False
    ended_at: str | None = None
    duration_seconds: float | None = None
    truncated: bool = False
    error: str | None = None

    def add_output(self, line: str, *, max_bytes: int) -> None:
        # `line` does not include trailing newline (we restore it during stitch).
        budget = max_bytes - self.bytes_so_far
        if budget <= 0:
            self.overflowed = True
            return
        encoded_len = len(line.encode("utf-8")) + 1  # +1 for the newline we'll add back
        if encoded_len > budget:
            # Take what fits; mark truncated.
            self.lines.append(line[:budget])
            self.bytes_so_far += budget
            self.overflowed = True
            return
        self.lines.append(line)
        self.bytes_so_far += encoded_len

    def freeze(self) -> CommandSlice:
        return CommandSlice(
            seq=self.seq,
            command=self.command,
            output="\n".join(self.lines) + ("\n" if self.lines else ""),
            started_at=self.started_at,
            ended_at=self.ended_at,
            duration_seconds=self.duration_seconds,
            truncated=self.truncated or self.overflowed,
            error=self.error,
        )


def extract_slices(
    log_path: Path,
    *,
    max_bytes_per_slice: int = DEFAULT_MAX_BYTES,
) -> list[CommandSlice]:
    """Parse a device log file into ordered :class:`CommandSlice` objects.

    Parameters
    ----------
    log_path:
        Path to the device log written by :class:`LogStorageSink`.
    max_bytes_per_slice:
        Defensive cap on UTF-8 bytes accumulated per slice. Output beyond
        the cap is dropped and the slice is marked ``truncated=True``.

    Notes
    -----
    Errors from missing files / unreadable bytes are propagated as
    :class:`TerminalhackError` so CLI callers get a single exception type
    to catch. The function is generator-style internally (constant
    memory per slice) but materialises the full list because callers
    typically want random access to look up a specific command.
    """
    if max_bytes_per_slice <= 0:
        raise TerminalhackError("max_bytes_per_slice must be positive")
    try:
        opened = log_path.open("r", encoding="utf-8", errors="replace")
    except OSError as exc:
        raise TerminalhackError(f"cannot read log {log_path}: {exc}") from exc
    with opened as fh:
        return list(_parse(fh, max_bytes=max_bytes_per_slice))


def _parse(lines: Iterable[str], *, max_bytes: int) -> Iterator[CommandSlice]:
    """Walk one line at a time, emitting slices on each command-end marker."""
    open_slice: _OpenSlice | None = None
    seq = -1
    for raw_line in lines:
        # Strip the trailing newline we added at write time. We re-attach
        # newlines when re-stitching output so callers see a faithful copy.
        line = raw_line.rstrip("\r\n")
        meta = _META_LINE_RE.match(line)
        if meta is None:
            # Plain output chunk - belongs to the currently open slice (if any).
            if open_slice is not None:
                open_slice.add_output(line, max_bytes=max_bytes)
            # Output before any command-start marker is dropped (it is meta /
            # banner text from the sink itself).
            continue

        kind = meta.group("kind")
        body = meta.group("body")
        if kind == "cmd":
            # If the previous slice never received a `command end`, flush it as
            # truncated. This commonly happens when the engine was killed.
            if open_slice is not None:
                open_slice.truncated = True
                yield open_slice.freeze()
            cmd_match = _CMD_BODY_RE.match(body)
            command = cmd_match.group("cmd") if cmd_match else body
            seq += 1
            open_slice = _OpenSlice(
                seq=seq,
                command=command,
                started_at=meta.group("ts"),
            )
        elif kind == "meta":
            end_match = _END_BODY_RE.match(body)
            if end_match is not None and open_slice is not None:
                open_slice.ended_at = meta.group("ts")
                try:
                    open_slice.duration_seconds = float(end_match.group("dur"))
                except (TypeError, ValueError):
                    open_slice.duration_seconds = None
                err = end_match.group("err")
                if err:
                    open_slice.error = err
                if end_match.group("trunc"):
                    open_slice.truncated = True
                yield open_slice.freeze()
                open_slice = None
            # Other meta lines (``connected``, ``device end ...``) are
            # navigational only - they don't bracket commands.
        elif kind == "error" and open_slice is not None:
            # Device-level failure mid-command: capture the error and close
            # the slice. We treat the error body as a single output line so
            # diffs surface it.
            open_slice.error = body
            open_slice.add_output(body, max_bytes=max_bytes)
            yield open_slice.freeze()
            open_slice = None

    # End of file. Anything still open is unterminated -> truncated.
    if open_slice is not None:
        open_slice.truncated = True
        yield open_slice.freeze()


def find_slice(
    slices: list[CommandSlice],
    *,
    seq: int | None = None,
    command: str | None = None,
) -> CommandSlice | None:
    """Locate a single slice by ``seq`` or by exact command text.

    ``seq`` wins when both are provided. ``command`` is matched
    case-sensitively against the literal command text (the user knows
    what they typed).
    """
    if seq is not None:
        for s in slices:
            if s.seq == seq:
                return s
        return None
    if command is not None:
        for s in slices:
            if s.command == command:
                return s
        return None
    return slices[-1] if slices else None
