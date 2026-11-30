"""Resilience tests for the live Run WebSocket route."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from starlette.websockets import WebSocketDisconnect

from terminalhack.web.routes.run import _heartbeat_loop


class _FakeHeartbeatWebSocket:
    """Tiny stand-in for Starlette's WebSocket send surface."""

    def __init__(self, *, fail_after: int | None = None) -> None:
        self.sent: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._send_count = 0
        self._fail_after = fail_after

    async def send_json(self, payload: dict[str, Any]) -> None:
        if self._fail_after is not None and self._send_count >= self._fail_after:
            raise RuntimeError("socket closed")
        self._send_count += 1
        await self.sent.put(payload)


@pytest.mark.asyncio
async def test_heartbeat_loop_sends_periodic_heartbeat_frames() -> None:
    """Idle runs still produce WebSocket traffic so clients/proxies stay alive."""
    websocket = _FakeHeartbeatWebSocket()
    task = asyncio.create_task(
        _heartbeat_loop(websocket, interval_seconds=0.01),
    )
    try:
        payload = await asyncio.wait_for(websocket.sent.get(), timeout=1.0)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    assert payload["kind"] == "heartbeat"


@pytest.mark.asyncio
async def test_heartbeat_loop_exits_when_socket_send_fails() -> None:
    """Heartbeat send failure is treated like disconnect, not as a task leak."""
    websocket = _FakeHeartbeatWebSocket(fail_after=0)

    await asyncio.wait_for(
        _heartbeat_loop(websocket, interval_seconds=0.01),
        timeout=1.0,
    )
    assert websocket.sent.empty()


@pytest.mark.asyncio
async def test_heartbeat_loop_exits_when_socket_disconnects() -> None:
    """Starlette disconnects are swallowed so the route can tear down quietly."""

    class _DisconnectingWebSocket(_FakeHeartbeatWebSocket):
        async def send_json(self, payload: dict[str, Any]) -> None:
            raise WebSocketDisconnect(code=1006)

    websocket = _DisconnectingWebSocket()

    await asyncio.wait_for(
        _heartbeat_loop(websocket, interval_seconds=0.01),
        timeout=1.0,
    )
