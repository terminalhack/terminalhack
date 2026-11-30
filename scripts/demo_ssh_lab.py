#!/usr/bin/env python3
"""Minimal local AsyncSSH multi-vendor lab emulator for TerminalHack demos.

Spins up 4 real SSH servers on 127.0.0.1:
  * 127.0.0.1:2221 -> cisco-r1      (Cisco IOS-XE Edge Router 1 - Healthy)
  * 127.0.0.1:2222 -> cisco-r2      (Cisco IOS-XE Edge Router 2 - Gi0/2 down & BGP Idle)
  * 127.0.0.1:2223 -> linux-srv1    (Ubuntu 24.04 LTS App Server)
  * 127.0.0.1:2224 -> fortigate-fw1 (FortiGate-60F FortiOS v7.4 Firewall)

Accepts any username/password or key on 127.0.0.1 so operators can immediately
test and demo TerminalHack's Cookout Board, MCP Gateway, Secret Redaction,
Cross-Device Diff Compression, and Human-in-the-Loop Guardrail Approvals.
"""

from __future__ import annotations

import asyncio
import signal
import sys
from dataclasses import dataclass

import asyncssh


@dataclass(slots=True, frozen=True)
class EmulatedDeviceProfile:
    name: str
    port: int
    prompt: str
    vendor: str
    responses: dict[str, str]


PROFILES: tuple[EmulatedDeviceProfile, ...] = (
    EmulatedDeviceProfile(
        name="cisco-r1",
        port=2221,
        prompt="cisco-r1#",
        vendor="cisco_ios",
        responses={
            "show version": (
                "Cisco IOS XE Software, Version 17.09.04a\n"
                "Cisco ISR4431/K9 (1RU) processor with 1795979K/6147K bytes of memory.\n"
                "System image file is \"bootflash:isr4400-universalk9.17.09.04a.SPA.bin\"\n"
                "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0\n"
            ),
            "show ip interface brief": (
                "Interface              IP-Address      OK? Method Status                Protocol\n"
                "GigabitEthernet0/0     10.0.1.1        YES NVRAM  up                    up\n"
                "GigabitEthernet0/1     10.0.2.1        YES NVRAM  up                    up\n"
                "GigabitEthernet0/2     172.16.0.1      YES NVRAM  up                    up\n"
                "Loopback0              10.255.0.1      YES NVRAM  up                    up\n"
            ),
            "show interfaces status": (
                "Port      Name               Status       Vlan       Duplex  Speed Type\n"
                "Gi0/0     WAN-Primary        connected    routed     a-full  a-1000 RJ45\n"
                "Gi0/1     LAN-Core           connected    routed     a-full  a-1000 RJ45\n"
                "Gi0/2     Cross-Link         connected    routed     a-full  a-1000 RJ45\n"
            ),
            "show ip bgp summary": (
                "BGP router identifier 10.255.0.1, local AS number 65001\n"
                "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
                "10.255.0.2      4        65001    1420    1422       18    0    0 14d02h          12\n"
                "203.0.113.1     4        65100    8912    8905       18    0    0 14d02h          48\n"
            ),
            "show ip route summary": (
                "IP routing table name is default (0x0)\n"
                "Route Source    Networks    Subnets     Replicates  Overhead    Memory (bytes)\n"
                "connected       0           4           0           384         1216\n"
                "bgp 65001       12          48          0           5760        18240\n"
            ),
            "show running-config": (
                "Building configuration...\n"
                "Current configuration : 1842 bytes\n"
                "!\n"
                "version 17.9\n"
                "hostname cisco-r1\n"
                "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0\n"
                "username admin privilege 15 secret 9 $9$kL92mN1$superSecretHashValue111\n"
                "snmp-server community CorpSecretCommunityRO RO\n"
                "!\n"
                "interface GigabitEthernet0/0\n"
                " ip address 10.0.1.1 255.255.255.0\n"
                "!\n"
                "router bgp 65001\n"
                " bgp log-neighbor-changes\n"
                " neighbor 10.255.0.2 remote-as 65001\n"
                "!\n"
                "end\n"
            ),
            "reload": "Reload scheduled in 1 minute. Reload reason: Maintenance approved via TerminalHack HIL.\n",
        },
    ),
    EmulatedDeviceProfile(
        name="cisco-r2",
        port=2222,
        prompt="cisco-r2#",
        vendor="cisco_ios",
        responses={
            "show version": (
                "Cisco IOS XE Software, Version 17.09.04a\n"
                "Cisco ISR4431/K9 (1RU) processor with 1795979K/6147K bytes of memory.\n"
                "System image file is \"bootflash:isr4400-universalk9.17.09.04a.SPA.bin\"\n"
                "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0\n"
            ),
            "show ip interface brief": (
                "Interface              IP-Address      OK? Method Status                Protocol\n"
                "GigabitEthernet0/0     10.0.1.2        YES NVRAM  up                    up\n"
                "GigabitEthernet0/1     10.0.2.2        YES NVRAM  up                    up\n"
                "GigabitEthernet0/2     172.16.0.2      YES NVRAM  down                  down\n"
                "Loopback0              10.255.0.2      YES NVRAM  up                    up\n"
            ),
            "show interfaces status": (
                "Port      Name               Status       Vlan       Duplex  Speed Type\n"
                "Gi0/0     WAN-Secondary      connected    routed     a-full  a-1000 RJ45\n"
                "Gi0/1     LAN-Core           connected    routed     a-full  a-1000 RJ45\n"
                "Gi0/2     Cross-Link         notconnect   routed     auto    auto   RJ45\n"
            ),
            "show ip bgp summary": (
                "BGP router identifier 10.255.0.2, local AS number 65001\n"
                "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
                "10.255.0.1      4        65001    1422    1420       18    0    0 14d02h          12\n"
                "203.0.113.2     4        65100      14      19        1    0    0 00:12:41 Idle\n"
            ),
            "show ip route summary": (
                "IP routing table name is default (0x0)\n"
                "Route Source    Networks    Subnets     Replicates  Overhead    Memory (bytes)\n"
                "connected       0           3           0           288         912\n"
                "bgp 65001       12          0           0           1152        3648\n"
            ),
            "show running-config": (
                "Building configuration...\n"
                "Current configuration : 1810 bytes\n"
                "!\n"
                "version 17.9\n"
                "hostname cisco-r2\n"
                "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0\n"
                "username admin privilege 15 secret 9 $9$xY88zQ2$anotherSecretHash222\n"
                "snmp-server community CorpSecretCommunityRO RO\n"
                "!\n"
                "interface GigabitEthernet0/0\n"
                " ip address 10.0.1.2 255.255.255.0\n"
                "!\n"
                "router bgp 65001\n"
                " bgp log-neighbor-changes\n"
                " neighbor 10.255.0.1 remote-as 65001\n"
                "!\n"
                "end\n"
            ),
            "reload": "Reload scheduled in 1 minute on cisco-r2. Proceeding with warm reboot.\n",
        },
    ),
    EmulatedDeviceProfile(
        name="linux-srv1",
        port=2223,
        prompt="admin@linux-srv1:~$",
        vendor="linux",
        responses={
            "uname -a": "Linux linux-srv1 6.8.0-45-generic #45-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\n",
            "uptime": " 19:42:10 up 42 days,  7:15,  1 user,  load average: 0.18, 0.22, 0.19\n",
            "df -h": (
                "Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/nvme0n1p1  100G   34G   66G  34% /\n"
                "tmpfs           7.8G  1.2M  7.8G   1% /run\n"
            ),
            "free -m": (
                "               total        used        free      shared  buff/cache   available\n"
                "Mem:           15984        4120        8240          64        3624       11540\n"
                "Swap:           2047           0        2047\n"
            ),
            "ip -br addr": (
                "lo               UNKNOWN        127.0.0.1/8 ::1/128\n"
                "eth0             UP             10.0.10.21/24 fe80::216:3eff:fe10:15/64\n"
            ),
            "show version": (
                "Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)\n"
                "Uptime: 42 days, 7:15 | Load average: 0.18, 0.22, 0.19\n"
            ),
            "show ip interface brief": (
                "Interface        Address            State\n"
                "eth0             10.0.10.21/24      UP\n"
                "docker0          172.17.0.1/16      UP\n"
            ),
        },
    ),
    EmulatedDeviceProfile(
        name="fortigate-fw1",
        port=2224,
        prompt="FG60F-FW1 #",
        vendor="fortigate",
        responses={
            "get system status": (
                "Version: FortiGate-60F v7.4.3,build2573,240514 (GA.F)\n"
                "Firmware Signature: certified\n"
                "Serial-Number: FGT60FTK22098765\n"
                "IPS-DB: 6.00741(2015-12-01 02:30)\n"
                "System time: Sun Nov 29 19:42:00 2026\n"
            ),
            "get system interface physical": (
                "== [onboard] ==\n"
                "    ===[wan1]\n"
                "        mode: static\n"
                "        ip: 203.0.113.10 255.255.255.0\n"
                "        status: up\n"
                "        speed: 1000Mbps (Duplex: full)\n"
                "    ===[internal1]\n"
                "        mode: static\n"
                "        ip: 10.0.10.1 255.255.255.0\n"
                "        status: up\n"
                "        speed: 1000Mbps (Duplex: full)\n"
            ),
            "show version": (
                "FortiGate-60F v7.4.3,build2573 (FortiOS GA.F)\n"
                "Serial-Number: FGT60FTK22098765 | HA mode: Standalone\n"
                "password=FortiAdminSuperSecretToken999\n"
            ),
            "show ip interface brief": (
                "Interface   IP-Address        Status   Speed\n"
                "wan1        203.0.113.10/24   up       1000Mbps full\n"
                "internal1   10.0.10.1/24      up       1000Mbps full\n"
                "dmz         10.0.20.1/24      up       1000Mbps full\n"
            ),
            "show running-config": (
                "#config-version=FG60F-7.4.3-FW-build2573\n"
                "config system global\n"
                "    set hostname \"FG60F-FW1\"\n"
                "end\n"
                "config system admin\n"
                "    edit \"admin\"\n"
                "        set password ENC AK1w8abcSecretFortiKey==\n"
                "    next\n"
                "end\n"
            ),
            "reload": "FortiGate-60F system rebooting now...\n",
        },
    ),
)


class _LabSSHServer(asyncssh.SSHServer):
    def begin_auth(self, username: str) -> bool:
        # Require auth so password auth succeeds cleanly
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        return True


def _make_handler(profile: EmulatedDeviceProfile) -> object:
    async def _handle_process(process: asyncssh.SSHServerProcess[str]) -> None:
        # Interactive shell mode (used by TerminalHack's SSHClient)
        if process.command is None:
            process.stdout.write(f"Connected to {profile.name} ({profile.vendor})\n{profile.prompt} ")
            try:
                while not process.stdin.at_eof():
                    line = await process.stdin.readline()
                    if not line:
                        break
                    cmd = line.strip()
                    if cmd in ("exit", "quit", "logout"):
                        break
                    if not cmd:
                        process.stdout.write(f"{profile.prompt} ")
                        continue
                    output = _lookup_response(profile, cmd)
                    process.stdout.write(f"{cmd}\n{output}{profile.prompt} ")
            except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged, Exception):
                pass
            finally:
                process.exit(0)
            return

        # Single-command exec mode fallback
        cmd = process.command.strip()
        process.stdout.write(_lookup_response(profile, cmd))
        process.exit(0)

    return _handle_process


def _lookup_response(profile: EmulatedDeviceProfile, cmd: str) -> str:
    if cmd in profile.responses:
        return profile.responses[cmd]
    # Prefix / pipe filter support
    base_cmd = cmd.split("|")[0].strip()
    if base_cmd in profile.responses:
        raw = profile.responses[base_cmd]
        if "| include" in cmd:
            pattern = cmd.split("| include", 1)[1].strip()
            matched = [line for line in raw.splitlines() if pattern in line]
            return ("\n".join(matched) + "\n") if matched else "\n"
        return raw
    return f"[{profile.name}] executed: {cmd}\n"


async def main() -> None:
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    servers = []
    for profile in PROFILES:
        srv = await asyncssh.create_server(
            _LabSSHServer,
            "127.0.0.1",
            profile.port,
            server_host_keys=[host_key],
            process_factory=_make_handler(profile),
            encoding="utf-8",
        )
        servers.append(srv)
        print(
            f"[demo-ssh-lab] {profile.name:<15} ({profile.vendor:<10}) listening on 127.0.0.1:{profile.port}",
            flush=True,
        )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    await stop_event.wait()
    for srv in servers:
        srv.close()
        await srv.wait_closed()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
