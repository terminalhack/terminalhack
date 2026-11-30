"""SSH transport subsystem: client, jump host tunnels, and connection pool."""

from __future__ import annotations

from terminalhack.ssh.client import (
    CommandResult,
    ConnectOptions,
    HostKeyPolicy,
    OutputChunk,
    SSHClient,
)
from terminalhack.ssh.jumphost import JumpHostManager
from terminalhack.ssh.pool import ConnectionPool

__all__ = [
    "CommandResult",
    "ConnectOptions",
    "ConnectionPool",
    "HostKeyPolicy",
    "JumpHostManager",
    "OutputChunk",
    "SSHClient",
]
