"""vManage jump-host mode tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import pytest

from terminalhack.auth.credentials import ResolvedCredential, Secret
from terminalhack.errors import AuthenticationError
from terminalhack.inventory import Device, DeviceAuth, Inventory, JumpHost, load_inventory_from_str
from terminalhack.ssh.client import ConnectOptions, OutputChunk, SSHClient
from terminalhack.ssh.jumphost import JumpHostManager
from terminalhack.ssh.pool import ConnectionPool


class _Resolver:
    def resolve(
        self,
        device: Device,
        *,
        default_username: str | None = None,
    ) -> ResolvedCredential:
        return ResolvedCredential(
            username=device.username or default_username or "admin",
            password=Secret("secret"),
            methods_attempted=("password",),
        )


class _FakeTunnel:
    def __init__(self) -> None:
        self.closed = False

    def is_closed(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


def _device(name: str, jump_host: JumpHost) -> Device:
    return Device(
        name=name,
        host=f"10.0.0.{len(name)}",
        port=jump_host.edge_port,
        username="admin",
        device_type="cisco_ios",
        auth=DeviceAuth(password_var="EDGE_PASSWORD"),
        jump_host=jump_host,
    )


def test_loader_accepts_vmanage_jump_host_and_uses_edge_port_by_default() -> None:
    inventory = load_inventory_from_str(
        """
defaults:
  port: 22
  username: admin
  device_type: linux
groups:
  sdwan-edge:
    jump_host:
      mode: vmanage
      host: vmanage.example.com
      username: vmadmin
      password_var: VMANAGE_PASSWORD
      edge_port: 830
    auth:
      password_var: EDGE_PASSWORD
    devices:
      - name: edge-01
        host: 10.0.0.11
        device_type: cisco_ios
      - name: edge-02
        host: 10.0.0.12
        port: 2022
        device_type: cisco_ios
""",
    )

    edge_01 = inventory.device("edge-01")
    edge_02 = inventory.device("edge-02")
    assert edge_01.port == 830
    assert edge_02.port == 2022
    assert edge_01.jump_host is not None
    assert edge_01.jump_host.mode == "vmanage"
    assert edge_01.jump_host.shell_command == "shell"


def test_loader_rejects_invalid_vmanage_mode_and_edge_port() -> None:
    with pytest.raises(Exception, match="jump_host"):
        load_inventory_from_str(
            """
groups:
  bad:
    jump_host:
      mode: telnet
      host: vmanage.example.com
      username: admin
    devices:
      - name: edge-01
        host: 10.0.0.11
""",
        )

    with pytest.raises(Exception, match="edge_port"):
        load_inventory_from_str(
            """
groups:
  bad:
    jump_host:
      mode: vmanage
      host: vmanage.example.com
      username: admin
      edge_port: 70000
    devices:
      - name: edge-01
        host: 10.0.0.11
""",
        )


@pytest.mark.asyncio
async def test_standard_ssh_jump_host_reuses_shared_tunnel(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    async def fake_connect(**kwargs: Any) -> _FakeTunnel:
        calls.append(kwargs)
        return _FakeTunnel()

    monkeypatch.setattr("terminalhack.ssh.jumphost.asyncssh.connect", fake_connect)
    jump = JumpHost(host="bastion.example.com", username="jump")
    manager = JumpHostManager(_Resolver(), connect_timeout=1.0)  # type: ignore[arg-type]

    first = await manager.get_tunnel(jump)
    second = await manager.get_tunnel(jump)

    assert first is second
    assert len(calls) == 1
    assert calls[0]["host"] == "bastion.example.com"


@pytest.mark.asyncio
async def test_vmanage_jump_host_uses_per_device_tunnel(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    async def fake_connect(**kwargs: Any) -> _FakeTunnel:
        calls.append(kwargs)
        return _FakeTunnel()

    monkeypatch.setattr("terminalhack.ssh.jumphost.asyncssh.connect", fake_connect)
    jump = JumpHost(host="vmanage.example.com", username="jump", mode="vmanage")
    manager = JumpHostManager(_Resolver(), connect_timeout=1.0)  # type: ignore[arg-type]

    first = await manager.get_tunnel_for_device(jump, _device("edge-01", jump))
    second = await manager.get_tunnel_for_device(jump, _device("edge-02", jump))
    again = await manager.get_tunnel_for_device(jump, _device("edge-01", jump))

    assert first is again
    assert first is not second
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_connection_pool_vmanage_connects_to_vmanage_not_edge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    async def fake_connect(**kwargs: Any) -> _FakeConnection:
        calls.append(kwargs)
        return _FakeConnection(_FakeProcess())

    monkeypatch.setattr("terminalhack.ssh.client.asyncssh.connect", fake_connect)
    jump = JumpHost(host="vmanage.example.com", username="vmadmin", mode="vmanage")
    device = _device("edge-01", jump)
    inventory = Inventory(devices=(device,), groups=())
    pool = ConnectionPool(
        inventory,
        _Resolver(),  # type: ignore[arg-type]
        options=ConnectOptions(connect_timeout=1.0, idle_keepalive=1.0),
    )

    try:
        async with pool.acquire(device):
            pass
    finally:
        await pool.close()

    assert len(calls) == 1
    assert calls[0]["host"] == "vmanage.example.com"
    assert calls[0]["port"] == 22
    assert calls[0]["username"] == "vmadmin"


class _FakeStdout:
    def __init__(self) -> None:
        self._chunks: list[str] = []

    def push(self, text: str) -> None:
        self._chunks.append(text)

    async def read(self, _size: int) -> str:
        if not self._chunks:
            return ""
        return self._chunks.pop(0)


class _FakeStdin:
    def __init__(self, stdout: _FakeStdout, *, require_password: bool) -> None:
        self.writes: list[str] = []
        self._stdout = stdout
        self._require_password = require_password

    def write(self, text: str) -> None:
        self.writes.append(text)
        command = text.strip()
        if command == "vshell":
            self._stdout.push("vmanage:~$")
        elif command.startswith("ssh -p "):
            self._stdout.push("Password: " if self._require_password else "edge#")
        elif command in {"secret", "terminal length 0"}:
            self._stdout.push("\nedge#")
        else:
            self._stdout.push(f"{command}\ncommand output\nedge#")


class _FakeProcess:
    def __init__(
        self,
        *,
        require_password: bool = True,
        initial_text: str = "",
    ) -> None:
        self.stdout = _FakeStdout()
        if initial_text:
            self.stdout.push(initial_text)
        self.stdin = _FakeStdin(self.stdout, require_password=require_password)
        self.closed = False

    def is_closing(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


class _FakeConnection:
    def __init__(self, process: _FakeProcess) -> None:
        self.process = process

    async def create_process(self, **_kwargs: Any) -> _FakeProcess:
        return self.process


def _vmanage_client(
    *,
    password_text: str | None = "secret",
    initial_text: str = "",
) -> tuple[SSHClient, _FakeProcess]:
    jump = JumpHost(
        host="vmanage.example.com",
        username="vmadmin",
        mode="vmanage",
        shell_command="vshell",
    )
    device = _device("edge-01", jump)
    password = Secret(password_text) if password_text is not None else None
    credential = ResolvedCredential(
        username="admin",
        use_agent=password is None,
        password=password,
        methods_attempted=("test",),
    )
    process = _FakeProcess(initial_text=initial_text)
    client = SSHClient(device, credential, options=ConnectOptions(idle_keepalive=1.0))
    client._conn = _FakeConnection(process)  # type: ignore[assignment]
    return client, process


async def _collect(stream: AsyncIterator[OutputChunk]) -> list[OutputChunk]:
    return [chunk async for chunk in stream]


@pytest.mark.asyncio
async def test_vmanage_shell_setup_sends_password_and_streams_command() -> None:
    client, process = _vmanage_client()

    chunks = await _collect(client.stream("show version"))

    assert process.stdin.writes == [
        "vshell\n",
        "ssh -p 830 admin@10.0.0.7\n",
        "secret\n",
        "terminal length 0\n",
        "show version\n",
    ]
    assert "".join(chunk.text for chunk in chunks) == "show version\ncommand output\nedge#"


@pytest.mark.asyncio
async def test_vmanage_shell_setup_ignores_initial_vmanage_prompt() -> None:
    client, process = _vmanage_client(initial_text="vmanage2# ")

    await _collect(client.stream("show version"))

    assert process.stdin.writes[:4] == [
        "vshell\n",
        "ssh -p 830 admin@10.0.0.7\n",
        "secret\n",
        "terminal length 0\n",
    ]


@pytest.mark.asyncio
async def test_vmanage_shell_password_prompt_without_password_fails() -> None:
    client, process = _vmanage_client(password_text=None)

    with pytest.raises(AuthenticationError, match="requested a password"):
        await _collect(client.stream("show version"))

    assert process.stdin.writes == ["vshell\n", "ssh -p 830 admin@10.0.0.7\n"]
