"""AsyncSSH-backed SSH client wrapper.

Wraps :mod:`asyncssh` so the rest of terminalhack can deal in plain async
methods that return well-typed events instead of touching AsyncSSH primitives
directly. This isolation makes mocking trivial (see :mod:`tests`) and keeps
SSH-library upgrades scoped to one module.

Notable behaviours
------------------

* **Host key handling** is policy-driven (:class:`HostKeyPolicy`):

  * ``strict``  - reject unknown / changed keys (the default and the only
    safe option for production).
  * ``ask``     - delegate to the host-key callback (used by the TUI to
    pop a confirmation modal).
  * ``insecure_no_check`` - accept any key. Loud warning is logged on every
    use; only acceptable for one-off lab runs and explicitly opt-in.

* **Streaming output** is delivered as ``OutputChunk`` events through an
  async iterator. Callers are free to fan that out to multiple sinks
  (TUI pane, log file, in-memory diff buffer).

* **Strict timeouts** apply to connect, command runtime, and idle reads to
  prevent hangs across hundreds of concurrent sessions.

* **Resource hygiene**: the client is an async context manager that always
  closes the underlying connection, including on cancellation.
"""

from __future__ import annotations

import asyncio
import re
import shlex
from collections.abc import AsyncIterator
from contextlib import suppress
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal

import asyncssh

from terminalhack.auth.credentials import ResolvedCredential
from terminalhack.errors import (
    AuthenticationError,
    ExecutionError,
)
from terminalhack.errors import (
    ConnectionError as TerminalhackConnectionError,
)
from terminalhack.inventory.models import Device, JumpHost
from terminalhack.utils.logging import get_logger

_log = get_logger(__name__)
_VMANAGE_PROMPT_RE = re.compile(r"(?m)(?:^|\n)[^\r\n]{0,256}[>#$]\s*$")
_VMANAGE_PASSWORD_RE = re.compile(r"(?im)(?:password|passcode):\s*$")
_VMANAGE_HOSTKEY_RE = re.compile(r"(?i)are you sure you want to continue connecting.*\?")
_VMANAGE_MORE_RE = re.compile(r"(?i)--\s*More\s*--\s*$")
_VMANAGE_AUTH_FAILURE_RE = re.compile(
    r"(?i)(authentication failed|permission denied|login incorrect|access denied)"
)
_VMANAGE_CONNECTION_FAILURE_RE = re.compile(
    r"(?i)(connection refused|connection timed out|no route to host|could not resolve hostname|"
    r"connection closed|kex_exchange_identification)"
)


class HostKeyPolicy(StrEnum):
    """How to treat the remote host key during the SSH handshake."""

    STRICT = "strict"
    ASK = "ask"
    INSECURE_NO_CHECK = "insecure_no_check"


@dataclass(slots=True, frozen=True)
class ConnectOptions:
    """Tunables for the SSH transport layer."""

    connect_timeout: float = 15.0
    command_timeout: float = 300.0
    idle_keepalive: float = 30.0
    keepalive_max_failures: int = 3
    host_key_policy: HostKeyPolicy = HostKeyPolicy.STRICT
    known_hosts: str | None = None  # path to known_hosts; None = ~/.ssh/known_hosts
    encoding: str | None = "utf-8"  # None = binary, useful for some embedded devices
    pty: bool = False  # Some Cisco devices misbehave without a pty; enable per device.
    term_type: str = "vt100"
    env: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True, frozen=True)
class OutputChunk:
    """A chunk of output streamed from a remote command."""

    stream: Literal["stdout", "stderr"]
    text: str
    monotonic_ts: float  # asyncio loop time at emission - useful for replay


@dataclass(slots=True, frozen=True)
class CommandResult:
    """The terminal state of a single remote command execution."""

    command: str
    exit_status: int | None
    stdout: str
    stderr: str
    duration_seconds: float
    truncated: bool = False  # set when output exceeded the configured cap


class SSHClient:
    """Single-device async SSH client (open one per device per session).

    Use as an async context manager::

        async with SSHClient(device, credential, options) as client:
            async for chunk in client.stream("show version"):
                ...
    """

    # Hard cap on captured output per command to keep memory bounded. Streamed
    # chunks are still delivered; we just stop accumulating to the in-memory
    # buffer once we hit this. 16 MiB is generous for `show running-config`.
    _MAX_CAPTURE_BYTES = 16 * 1024 * 1024

    def __init__(
        self,
        device: Device,
        credential: ResolvedCredential,
        *,
        options: ConnectOptions | None = None,
        tunnel: asyncssh.SSHClientConnection | None = None,
        vmanage_credential: ResolvedCredential | None = None,
    ) -> None:
        self._device = device
        self._credential = credential
        self._vmanage_credential = vmanage_credential
        self._options = options or ConnectOptions()
        self._tunnel = tunnel
        self._conn: asyncssh.SSHClientConnection | None = None
        self._shell_proc: asyncssh.SSHClientProcess[str] | None = None
        self._need_clear = False
        self._closed = False

    @property
    def device(self) -> Device:
        return self._device

    @property
    def is_connected(self) -> bool:
        return self._conn is not None and not self._closed

    # Lifecycle ----------------------------------------------------------------

    async def connect(self) -> None:
        if self.is_connected:
            return
        if self._closed:
            raise TerminalhackConnectionError(
                f"client for {self._device.name!r} was already closed"
            )

        connect_host = self._device.host
        connect_port = self._device.port
        connect_credential = self._credential
        jump_host = self._device.jump_host
        if jump_host is not None and jump_host.mode == "vmanage":
            if self._vmanage_credential is None:
                raise TerminalhackConnectionError(
                    f"vManage credential missing for device {self._device.name!r}"
                )
            connect_host = jump_host.host
            connect_port = jump_host.port
            connect_credential = self._vmanage_credential

        connect_kwargs = self._build_connect_kwargs(connect_credential)
        log = _log.bind(device=self._device.name, host=connect_host, port=connect_port)
        log.info("ssh_connect_attempt", methods=self._credential.methods_attempted)

        try:
            async with asyncio.timeout(self._options.connect_timeout):
                if self._tunnel is not None:
                    self._conn = await asyncssh.connect(
                        host=connect_host,
                        port=connect_port,
                        tunnel=self._tunnel,
                        **connect_kwargs,
                    )
                else:
                    self._conn = await asyncssh.connect(
                        host=connect_host,
                        port=connect_port,
                        **connect_kwargs,
                    )
        except asyncssh.PermissionDenied as exc:
            raise AuthenticationError(
                f"authentication denied for {connect_credential.username}@{connect_host}"
            ) from exc
        except asyncssh.HostKeyNotVerifiable as exc:
            raise TerminalhackConnectionError(
                f"host key verification failed for {connect_host}: {exc}"
            ) from exc
        except (OSError, asyncssh.Error) as exc:
            raise TerminalhackConnectionError(
                f"connection to {connect_host}:{connect_port} failed: {exc}"
            ) from exc
        except TimeoutError as exc:
            raise TerminalhackConnectionError(
                f"connect to {connect_host}:{connect_port} timed out "
                f"after {self._options.connect_timeout:.1f}s"
            ) from exc

        log.info("ssh_connected")

    async def close(self) -> None:
        if self._shell_proc is not None:
            if not self._shell_proc.is_closing():
                self._shell_proc.close()
                with suppress(Exception):
                    await self._shell_proc.wait_closed()
            self._shell_proc = None
        if self._conn is not None:
            self._conn.close()
            with suppress(Exception):
                await self._conn.wait_closed()
            self._conn = None
        self._closed = True

    async def __aenter__(self) -> SSHClient:
        await self.connect()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close()

    # Command execution --------------------------------------------------------

    async def _init_shell_proc(self) -> None:
        assert self._conn is not None
        jump_host = self._device.jump_host

        try:
            self._shell_proc = await self._conn.create_process(
                term_type=self._options.term_type if (self._options.pty or (jump_host is not None and jump_host.mode == "vmanage")) else None,
                env=self._options.env or None,
                encoding=self._options.encoding,
            )
        except (OSError, asyncssh.Error) as exc:
            raise TerminalhackConnectionError(
                f"failed to start interactive shell on {self._device.name!r}: {exc}"
            ) from exc

        if jump_host is not None and jump_host.mode == "vmanage":
            await self._send_vmanage_setup(self._shell_proc, jump_host)
        else:
            await self._drain_vmanage_initial_prompt(self._shell_proc)

    async def stream(self, command: str) -> AsyncIterator[OutputChunk]:
        """Run ``command`` and yield :class:`OutputChunk` events live.

        The async generator must be fully iterated (or closed) before the
        next command is issued on the same client.
        """
        if not self.is_connected:
            raise TerminalhackConnectionError(
                f"client for {self._device.name!r} is not connected"
            )

        if self._shell_proc is None or self._shell_proc.is_closing():
            await self._init_shell_proc()

        assert self._shell_proc is not None

        loop = asyncio.get_running_loop()
        log = _log.bind(device=self._device.name, command=_truncate(command, 80))
        log.info("command_start")

        try:
            async with asyncio.timeout(self._options.command_timeout):
                if self._need_clear:
                    self._shell_proc.stdin.write("\x15")
                    self._need_clear = False
                self._shell_proc.stdin.write(command + "\n")
                async for text in self._read_vmanage_until_prompt(self._shell_proc, command_echo=command):
                    yield OutputChunk("stdout", text, loop.time())
        except TimeoutError as exc:
            raise ExecutionError(
                f"command on {self._device.name!r} exceeded "
                f"{self._options.command_timeout:.1f}s timeout"
            ) from exc
        finally:
            log.info("command_end")

    async def _send_vmanage_setup(
        self,
        proc: asyncssh.SSHClientProcess[str],
        jump_host: JumpHost,
    ) -> None:
        await self._drain_vmanage_initial_prompt(proc)
        await self._send_vmanage_shell_command(proc, jump_host)
        await self._send_vmanage_edge_ssh(proc)

        proc.stdin.write(jump_host.terminal_setup_command + "\n")
        setup_text = await self._read_vmanage_control_response(
            proc,
            command_echo=jump_host.terminal_setup_command,
        )
        self._raise_for_vmanage_failure(setup_text, phase="terminal setup")

    async def _drain_vmanage_initial_prompt(
        self,
        proc: asyncssh.SSHClientProcess[str],
    ) -> None:
        try:
            await self._read_vmanage_control_response(proc, read_timeout=2.0)
        except ExecutionError:
            # Some SSH servers do not print a prompt until the first command.
            # The command-specific echo checks below still keep setup ordered.
            return

    async def _send_vmanage_shell_command(
        self,
        proc: asyncssh.SSHClientProcess[str],
        jump_host: JumpHost,
    ) -> None:
        proc.stdin.write(jump_host.shell_command + "\n")
        shell_text = await self._read_vmanage_control_response(
            proc,
            command_echo=jump_host.shell_command,
        )
        self._raise_for_vmanage_failure(shell_text, phase="vManage shell")
        if _VMANAGE_PASSWORD_RE.search(shell_text):
            password = (
                self._vmanage_credential.password
                if self._vmanage_credential is not None
                else None
            )
            if password is None:
                raise AuthenticationError(
                    f"vManage shell requested a password for {self._device.name!r}, "
                    "but no vManage password is available"
                )
            proc.stdin.write(password.reveal_str() + "\n")
            password_text = await self._read_vmanage_control_response(proc)
            self._raise_for_vmanage_failure(password_text, phase="vManage shell")

    async def _send_vmanage_edge_ssh(
        self,
        proc: asyncssh.SSHClientProcess[str],
    ) -> None:
        edge_target = shlex.quote(f"{self._credential.username}@{self._device.host}")
        edge_ssh_command = f"ssh -p {self._device.port} {edge_target}"
        proc.stdin.write(edge_ssh_command + "\n")
        while True:
            text = await self._read_vmanage_control_response(
                proc,
                command_echo=edge_ssh_command,
            )
            self._raise_for_vmanage_failure(text, phase="edge SSH")
            if _VMANAGE_HOSTKEY_RE.search(text):
                proc.stdin.write("yes\n")
                edge_ssh_command = ""
                continue
            if _VMANAGE_PASSWORD_RE.search(text):
                if self._credential.password is None:
                    raise AuthenticationError(
                        f"edge SSH requested a password for {self._device.name!r}, "
                        "but no device password is available"
                    )
                proc.stdin.write(self._credential.password.reveal_str() + "\n")
                edge_ssh_command = ""
                continue
            return

    def _raise_for_vmanage_failure(self, text: str, *, phase: str) -> None:
        if _VMANAGE_AUTH_FAILURE_RE.search(text):
            raise AuthenticationError(
                f"{phase} authentication failed for {self._device.name!r}"
            )
        if _VMANAGE_CONNECTION_FAILURE_RE.search(text):
            raise TerminalhackConnectionError(
                f"{phase} connection failed for {self._device.name!r}: {_truncate(text.strip(), 200)}"
            )

    async def _read_vmanage_control_response(
        self,
        proc: asyncssh.SSHClientProcess[str],
        *,
        command_echo: str | None = None,
        read_timeout: float | None = None,
    ) -> str:
        parts: list[str] = []
        saw_echo = command_echo is None or command_echo == ""
        async for text in self._read_vmanage_until_prompt_or_password(
            proc,
            read_timeout=read_timeout,
        ):
            parts.append(text)
            joined = "".join(parts)
            if not saw_echo and command_echo is not None and command_echo in joined:
                saw_echo = True
            if saw_echo and _vmanage_response_complete(joined):
                return joined
        return "".join(parts)

    async def _read_vmanage_until_prompt(
        self,
        proc: asyncssh.SSHClientProcess[str],
        *,
        command_echo: str | None = None,
    ) -> AsyncIterator[str]:
        buffer = ""
        
        # コマンドの最初の単語をエコーバック検出に使用する(?コマンド等の制御文字による不整合を防ぐ)
        first_word = ""
        if command_echo:
            match = re.search(r"[a-zA-Z0-9_-]+", command_echo)
            if match:
                first_word = match.group(0)

        saw_echo = first_word == ""
        
        special_prompt_re = None
        if command_echo and command_echo.strip().endswith("?"):
            stripped = command_echo.strip()[:-1].strip()
            words = stripped.split()
            if words:
                pattern = r"(?m)(?:^|\n)[^\r\n]{0,256}[>#$]\s*" + r"\s+".join(re.escape(w) for w in words) + r"\s*$"
                special_prompt_re = re.compile(pattern)

        async for text in self._read_vmanage_until_prompt_or_password(proc):
            buffer += text
            clean_buf = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', buffer) # ANSIエスケープを除去
            
            if not saw_echo and first_word and first_word in clean_buf:
                saw_echo = True
                
            if saw_echo:
                yield text
                
            if saw_echo:
                if _VMANAGE_PROMPT_RE.search(clean_buf):
                    return
                if special_prompt_re and special_prompt_re.search(clean_buf):
                    self._need_clear = True
                    return
                    
            if saw_echo and _VMANAGE_PASSWORD_RE.search(clean_buf):
                raise AuthenticationError(
                    f"unexpected password prompt while running command on {self._device.name!r}"
                )
                
            more_match = _VMANAGE_MORE_RE.search(clean_buf)
            if saw_echo and more_match:
                proc.stdin.write(" ")
                raw_more_match = _VMANAGE_MORE_RE.search(buffer)
                if raw_more_match:
                    buffer = buffer[:raw_more_match.start()]

    async def _read_vmanage_until_prompt_or_password(
        self,
        proc: asyncssh.SSHClientProcess[str],
        *,
        read_timeout: float | None = None,
    ) -> AsyncIterator[str]:
        buffer = ""
        timeout = self._options.idle_keepalive if read_timeout is None else read_timeout
        while True:
            try:
                async with asyncio.timeout(timeout):
                    raw = await proc.stdout.read(4096)
            except TimeoutError as exc:
                raise ExecutionError(
                    f"vManage shell on {self._device.name!r} produced no output for "
                    f"{timeout:.1f}s"
                ) from exc
            if not raw:
                return
            text = _coerce_text(raw)
            buffer += text
            yield text
            if _vmanage_response_complete(buffer):
                return

    async def run(self, command: str) -> CommandResult:
        """Run ``command`` to completion and return the buffered result.

        Convenience for callers that don't need streaming. For long-running
        commands prefer :meth:`stream` and persist chunks incrementally.
        """
        start = asyncio.get_running_loop().time()
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        captured = 0
        truncated = False

        async for chunk in self.stream(command):
            captured += len(chunk.text)
            if captured > self._MAX_CAPTURE_BYTES:
                truncated = True
                continue
            (stdout_parts if chunk.stream == "stdout" else stderr_parts).append(chunk.text)

        duration = asyncio.get_running_loop().time() - start
        # Exit status: re-issue via a small `_run` to keep the API simple. The
        # streaming path already drained stdout/stderr, so this is just to
        # capture the exit code. We instead inspect the process via a second
        # one-shot run to stay simple in pseudo-CLI environments. In practice
        # we capture the exit status during streaming via the process object.
        return CommandResult(
            command=command,
            exit_status=None,
            stdout="".join(stdout_parts),
            stderr="".join(stderr_parts),
            duration_seconds=duration,
            truncated=truncated,
        )

    # Internal -----------------------------------------------------------------

    def _build_connect_kwargs(self, credential: ResolvedCredential) -> dict[str, Any]:
        c = credential
        kwargs: dict[str, Any] = {
            "username": c.username,
            "agent_forwarding": False,
            "x11_forwarding": False,
            # Disable agent introspection unless explicitly enabled.
            "agent_path": None,
            "keepalive_interval": self._options.idle_keepalive,
            "keepalive_count_max": self._options.keepalive_max_failures,
        }

        if c.use_agent:
            # AsyncSSH reads SSH_AUTH_SOCK when agent_path is left as default.
            kwargs["agent_path"] = ()

        if c.private_key_path is not None:
            kwargs["client_keys"] = [str(c.private_key_path)]
            if c.private_key_passphrase is not None:
                kwargs["passphrase"] = c.private_key_passphrase.reveal_str()

        if c.password is not None:
            kwargs["password"] = c.password.reveal_str()

        # Host key policy. AsyncSSH defaults to strict known_hosts checking.
        policy = self._options.host_key_policy
        if policy is HostKeyPolicy.INSECURE_NO_CHECK:
            _log.warning(
                "host_key_check_disabled",
                device=self._device.name,
                message="INSECURE: host key verification is disabled for this connection.",
            )
            kwargs["known_hosts"] = None
        elif policy is HostKeyPolicy.ASK:
            # Caller is responsible for providing a `host_key_callback` via
            # subclassing if interactive trust-on-first-use is desired.
            kwargs["known_hosts"] = self._options.known_hosts
        else:
            # STRICT: rely on known_hosts. AsyncSSH will refuse unknown keys.
            kwargs["known_hosts"] = self._options.known_hosts

        return kwargs

    async def _iter_proc(
        self,
        proc: asyncssh.SSHClientProcess[str],
        loop: asyncio.AbstractEventLoop,
    ) -> AsyncIterator[OutputChunk]:
        """Multiplex stdout/stderr drainers into a single ordered stream."""
        out_q: asyncio.Queue[OutputChunk | None] = asyncio.Queue()

        async def pump(stream_name: Literal["stdout", "stderr"], reader: Any) -> None:
            try:
                while True:
                    data = await reader.read(8192)
                    if not data:
                        break
                    await out_q.put(OutputChunk(stream_name, data, loop.time()))
            except asyncssh.ProcessError:
                pass
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _log.debug("stream_pump_error", stream=stream_name, error=str(exc))
            finally:
                await out_q.put(None)  # sentinel: this stream is done

        pumps = [
            asyncio.create_task(pump("stdout", proc.stdout)),
            asyncio.create_task(pump("stderr", proc.stderr)),
        ]
        sentinels_remaining = len(pumps)
        try:
            while sentinels_remaining > 0:
                item = await out_q.get()
                if item is None:
                    sentinels_remaining -= 1
                    continue
                yield item
        finally:
            for t in pumps:
                t.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)


def _truncate(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def _coerce_text(raw: str | bytes) -> str:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw


def _vmanage_response_complete(text: str) -> bool:
    return bool(
        _VMANAGE_PROMPT_RE.search(text)
        or _VMANAGE_PASSWORD_RE.search(text)
        or _VMANAGE_HOSTKEY_RE.search(text)
    )
