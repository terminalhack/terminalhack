"""Regression tests for on-disk log line-ending normalisation.

When a pty is allocated (always for vManage mode, optionally per-device),
network gear emits CRLF line endings. Persisted verbatim, every line ends
with a trailing ``\\r`` which renders as a blank line between lines in the
web GUI's ``<pre>`` view, editors, and browsers. The :class:`LogStorageSink`
must collapse CRLF / bare CR to a single LF so the stored record is clean.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from terminalhack.exec.events import (
    CommandStart,
    DeviceStart,
    OutputChunkEvent,
    SessionStart,
)
from terminalhack.ssh.client import OutputChunk
from terminalhack.storage.index import SessionIndex
from terminalhack.storage.log_writer import LogStorageSink


def _chunk(text: str) -> OutputChunk:
    return OutputChunk(stream="stdout", text=text, monotonic_ts=0.0)


async def _drive(sink: LogStorageSink, *texts: str) -> None:
    sid, device = "sess1", "r1"
    await sink.handle(SessionStart(session_id=sid, devices=(device,)))
    await sink.handle(DeviceStart(session_id=sid, device=device))
    await sink.handle(CommandStart(session_id=sid, device=device, command="show ver", index=0))
    for t in texts:
        await sink.handle(
            OutputChunkEvent(session_id=sid, device=device, command="show ver", chunk=_chunk(t))
        )


def _device_log_text(root: Path) -> str:
    return (root / "sess1" / "r1.log").read_text(encoding="utf-8")


@pytest.fixture
def sink(tmp_path: Path) -> LogStorageSink:
    index = SessionIndex(path=tmp_path / "index.db")
    return LogStorageSink(root=tmp_path / "sessions", index=index)


async def test_crlf_collapsed_to_lf(sink: LogStorageSink, tmp_path: Path) -> None:
    await _drive(sink, "line one\r\nline two\r\n")
    await sink.aclose()

    text = _device_log_text(tmp_path / "sessions")
    assert "\r" not in text
    assert "line one\nline two\n" in text
    # No blank line injected between the two output lines.
    assert "line one\n\nline two" not in text


async def test_double_cr_lf_collapsed_to_single_lf(
    sink: LogStorageSink, tmp_path: Path
) -> None:
    # Some Cisco IOS-XE devices behind vManage emit \r\r\n per line. A naive
    # \r\n? rule would leave one stray \r as its own \n, injecting a blank
    # line between every real line.
    await _drive(sink, "line one\r\r\nline two\r\r\n")
    await sink.aclose()

    text = _device_log_text(tmp_path / "sessions")
    assert "\r" not in text
    assert "line one\nline two\n" in text
    assert "line one\n\nline two" not in text


async def test_bare_cr_collapsed_to_lf(sink: LogStorageSink, tmp_path: Path) -> None:
    await _drive(sink, "alpha\rbeta\r")
    await sink.aclose()

    text = _device_log_text(tmp_path / "sessions")
    assert "\r" not in text
    assert "alpha\nbeta\n" in text


async def test_lf_only_output_unchanged(sink: LogStorageSink, tmp_path: Path) -> None:
    await _drive(sink, "already\nclean\n")
    await sink.aclose()

    text = _device_log_text(tmp_path / "sessions")
    assert "already\nclean\n" in text
    assert "already\n\nclean" not in text
