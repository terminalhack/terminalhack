"""On-disk session/device log writer + manifest sink.

Each session gets a directory under ``$DATA_DIR/sessions/<session_id>/``:

::

    sessions/<session_id>/
        manifest.json            # human-readable summary, written at session end
        <device-1>.log           # raw stdout/stderr stream for device 1
        <device-2>.log
        ...

Lines are written as ``[ISO8601][stream] text`` to make grep-driven analysis
easy. Streams are interleaved per-device exactly as they arrived from the
remote so the on-disk record is the source of truth.

This module also exposes :class:`LogStorageSink`, an :class:`EventSink`
implementation that the execution engine can plug straight in. The sink
manages all file handles, indexes the session in SQLite, and writes the
final manifest. It does *no* fancy formatting and contains no terminal
escape sequences - those belong in renderers.
"""

from __future__ import annotations

import json
import re
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from terminalhack.errors import StorageError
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
)
from terminalhack.exec.sinks import EventSink
from terminalhack.storage.index import SessionIndex
from terminalhack.utils.logging import get_logger
from terminalhack.utils.paths import sessions_dir

_log = get_logger(__name__)

# Strip ANSI escape sequences before persisting. Some Cisco devices emit
# colourised output when a pty is allocated; we want clean text in logs.
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# Normalise line endings before persisting. When a pty is allocated (always
# for vManage mode, optionally per-device), network gear emits CRLF (``\r\n``)
# and sometimes bare CR. Some Cisco IOS-XE devices behind vManage even emit
# ``\r\r\n`` per line (a carriage return for the pty plus the real CRLF).
# Left intact, the trailing ``\r`` renders as a blank line between lines in
# browsers, editors, and the web GUI's ``<pre>`` view; a naive ``\r\n?`` rule
# would *also* turn ``\r\r\n`` into two LFs (``\n\n``), injecting a blank line
# of its own. So collapse any run of one-or-more CR followed by an optional LF
# down to a single LF, and any remaining bare CR run to a single LF too.
_CRLF_RE = re.compile(r"\r+\n|\r+")
# Disallow path-traversal in device names. Inventory validates already, but
# defence in depth is cheap.
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.\-]")


class LogStorageSink(EventSink):
    """Persists every event to disk + indexes it in SQLite."""

    def __init__(
        self,
        *,
        root: Path | None = None,
        index: SessionIndex | None = None,
        strip_ansi: bool = True,
    ) -> None:
        self._root = root or sessions_dir()
        self._index = index or SessionIndex()
        self._strip_ansi = strip_ansi
        self._session_dir: Path | None = None
        self._session_id: str | None = None
        self._handles: dict[str, TextIO] = {}
        self._device_command_seq: dict[str, int] = {}
        self._device_log_paths: dict[str, Path] = {}
        self._device_ends_with_newline: dict[str, bool] = {}
        # Pending commands by (device, command) -> seq. Used so CommandEnd can
        # find the matching seq even if multiple commands run on the same
        # device.
        self._pending_command_seq: dict[tuple[str, str], int] = {}
        # Track the manifest payload as we go so end-of-session is just a flush.
        self._manifest: dict[str, Any] = {}

    # EventSink ----------------------------------------------------------------

    async def handle(self, event: ExecutionEvent) -> None:
        try:
            if isinstance(event, SessionStart):
                self._on_session_start(event)
            elif isinstance(event, DeviceStart):
                self._on_device_start(event)
            elif isinstance(event, DeviceConnected):
                self._on_device_connected(event)
            elif isinstance(event, DeviceFailed):
                self._on_device_failed(event)
            elif isinstance(event, CommandStart):
                self._on_command_start(event)
            elif isinstance(event, OutputChunkEvent):
                self._on_output_chunk(event)
            elif isinstance(event, CommandEnd):
                self._on_command_end(event)
            elif isinstance(event, DeviceEnd):
                self._on_device_end(event)
            elif isinstance(event, SessionEnd):
                self._on_session_end(event)
        except StorageError as exc:
            _log.error("log_storage_error", error=str(exc))
        except Exception as exc:
            _log.error("log_storage_unexpected", error=str(exc))

    async def aclose(self) -> None:
        for fh in self._handles.values():
            try:
                fh.flush()
                fh.close()
            except OSError:
                pass
        self._handles.clear()
        self._index.close()

    # Event handlers -----------------------------------------------------------

    def _on_session_start(self, e: SessionStart) -> None:
        self._session_id = e.session_id
        self._session_dir = self._root / e.session_id
        try:
            self._session_dir.mkdir(parents=True, exist_ok=True)
            # Restrict permissions: logs may contain configs/secrets in output.
            with suppress(PermissionError, NotImplementedError):
                self._session_dir.chmod(0o700)
        except OSError as exc:
            raise StorageError(f"cannot create session dir {self._session_dir}: {exc}") from exc

        self._manifest = {
            "session_id": e.session_id,
            "label": e.label,
            "started_at": _now(),
            "devices": list(e.devices),
            "commands": list(e.commands),
            "device_results": {},
        }
        self._index.insert_session(
            session_id=e.session_id,
            label=e.label,
            devices=list(e.devices),
            commands=list(e.commands),
        )

    def _on_device_start(self, e: DeviceStart) -> None:
        path = self._device_log_path(e.device)
        # Open append, line-buffered. We rely on OS file locking implicitly:
        # only one task ever writes to a given device file.
        try:
            fh = path.open("a", buffering=1, encoding="utf-8", errors="replace")
        except OSError as exc:
            raise StorageError(f"cannot open log {path}: {exc}") from exc
        self._handles[e.device] = fh
        self._device_log_paths[e.device] = path
        self._device_command_seq[e.device] = 0
        self._device_ends_with_newline[e.device] = True
        self._index.upsert_device(
            session_id=e.session_id,
            device=e.device,
            log_path=path,
        )
        self._write_line(e.device, "meta", f"--- session {e.session_id} device {e.device} ---")

    def _on_device_connected(self, e: DeviceConnected) -> None:
        self._write_line(e.device, "meta", "connected")

    def _on_device_failed(self, e: DeviceFailed) -> None:
        self._write_line(
            e.device, "error", f"FAILED [{e.error_type}] {e.error}"
        )
        self._index.upsert_device(
            session_id=e.session_id,
            device=e.device,
            log_path=self._device_log_paths.get(
                e.device, self._device_log_path(e.device)
            ),
            success=False,
            error=f"{e.error_type}: {e.error}",
        )

    def _on_command_start(self, e: CommandStart) -> None:
        self._device_command_seq[e.device] = e.index
        self._pending_command_seq[(e.device, e.command)] = e.index
        self._index.insert_command_start(
            session_id=e.session_id,
            device=e.device,
            seq=e.index,
            command=e.command,
        )
        self._write_line(e.device, "cmd", f"$ {e.command}")

    def _on_output_chunk(self, e: OutputChunkEvent) -> None:
        if e.chunk is None:
            return
        text = e.chunk.text
        if self._strip_ansi:
            text = _ANSI_RE.sub("", text)
            # Collapse CRLF / bare CR to LF so pty-allocated sessions don't
            # leave a trailing \r on every line (which renders as a blank
            # line between lines). Tied to ``strip_ansi`` so a "raw" sink
            # still preserves the device's bytes verbatim.
            text = _CRLF_RE.sub("\n", text)
        # We avoid timestamping every chunk to keep logs readable; instead the
        # per-line wrapper attaches a single ts at chunk boundary.
        try:
            fh = self._handles[e.device]
        except KeyError:
            return
        try:
            if text:
                fh.write(text)
                self._device_ends_with_newline[e.device] = text.endswith("\n")
        except OSError as exc:
            raise StorageError(f"write to {e.device} log failed: {exc}") from exc

    def _on_command_end(self, e: CommandEnd) -> None:
        seq = self._pending_command_seq.pop(
            (e.device, e.command), self._device_command_seq.get(e.device, 0)
        )
        self._index.update_command_end(
            session_id=e.session_id,
            device=e.device,
            seq=seq,
            duration_sec=e.duration_seconds,
            truncated=e.truncated,
            error=e.error,
        )
        status = f"({e.duration_seconds:.2f}s)"
        if e.error:
            status += f" ERROR: {e.error}"
        if e.truncated:
            status += " [truncated]"
        self._write_line(e.device, "meta", f"command end {status}")

    def _on_device_end(self, e: DeviceEnd) -> None:
        self._write_line(e.device, "meta", f"device end success={e.success}")
        self._manifest.setdefault("device_results", {})[e.device] = {
            "success": e.success,
            "log_path": str(self._device_log_paths.get(e.device, "")),
        }
        # If we never observed a failure event we still mark success here.
        if e.success:
            self._index.upsert_device(
                session_id=e.session_id,
                device=e.device,
                log_path=self._device_log_paths.get(
                    e.device, self._device_log_path(e.device)
                ),
                success=True,
            )
        try:
            fh = self._handles.get(e.device)
            if fh is not None:
                fh.flush()
        except OSError:
            pass

    def _on_session_end(self, e: SessionEnd) -> None:
        self._manifest["ended_at"] = _now()
        self._manifest["success_count"] = e.success_count
        self._manifest["failed_count"] = e.failed_count
        self._manifest["duration_sec"] = e.duration_seconds
        self._index.finalize_session(
            session_id=e.session_id,
            success_count=e.success_count,
            failed_count=e.failed_count,
            duration_sec=e.duration_seconds,
        )
        if self._session_dir is not None:
            try:
                manifest_path = self._session_dir / "manifest.json"
                manifest_path.write_text(
                    json.dumps(self._manifest, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )
            except OSError as exc:
                raise StorageError(f"failed to write manifest: {exc}") from exc

    # Helpers ------------------------------------------------------------------

    def _device_log_path(self, device: str) -> Path:
        if self._session_dir is None:
            raise StorageError("session_dir not initialised; SessionStart not seen")
        safe = _SAFE_NAME_RE.sub("_", device)
        return self._session_dir / f"{safe}.log"

    def _write_line(self, device: str, kind: str, text: str) -> None:
        fh = self._handles.get(device)
        if fh is None:
            return
        try:
            if not self._device_ends_with_newline.get(device, True):
                fh.write("\n")
            fh.write(f"[{_now()}][{kind}] {text}\n")
            self._device_ends_with_newline[device] = True
        except OSError as exc:
            raise StorageError(f"log write failed for {device}: {exc}") from exc


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
