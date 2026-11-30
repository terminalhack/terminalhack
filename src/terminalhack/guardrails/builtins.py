"""Built-in dangerous-command guardrails shipped with terminalhack.

The defaults here are deliberately conservative. Every rule was chosen
because it satisfies all of:

1. **Real, irreversible damage.** A wrong ``write erase`` bricks a router
   until someone walks to the console; a wrong ``ls`` does not.
2. **Recognizable from the rendered command alone.** Patterns operate on
   the raw command string, so anything that requires multi-line config
   context (e.g. an ``shutdown`` *inside* an interface stanza) is
   intentionally omitted — the false-positive cost on a bare ``shutdown``
   in interactive use would dominate.
3. **Hard to spot in a hurry.** Operators routinely paste large
   change-sets; we want to catch the line that would otherwise sail past
   review.

Each rule has the most surgical possible regex. We use ``re.search``
(not ``fullmatch``) on the rendered command, so anchors (``^``) matter:
they prevent ``no`` matching in the middle of a comment.

Severity guide
--------------

* ``block`` — recovery requires physical access or out-of-band tooling.
  Two rules ship at this level: ``write erase`` and ``rm -rf /`` style
  destruction. Bypass requires explicit policy configuration.
* ``confirm`` — destructive but recoverable with reasonable effort
  (``reload``, ``shutdown``, ``request system reboot``). Default for
  most rules.
* ``warn`` — used sparingly for "audit trail desired" patterns where
  blocking would be paternalistic but a record matters.

Naming convention
-----------------

``<device-family>-<short-action>``: ``cisco-ios-reload``,
``linux-rm-rootfs``, ``junos-request-reboot``. Stable and grep-able for
bypass lists.
"""

from __future__ import annotations

from terminalhack.guardrails.models import Guardrail, GuardrailSeverity
from terminalhack.guardrails.policy import GuardrailRegistry

# ---------------------------------------------------------------------------
# Cisco IOS / IOS-XE / NX-OS / IOS-XR
# ---------------------------------------------------------------------------
#
# The Cisco rules share a few patterns across platforms (e.g. ``reload``)
# but list device types explicitly per rule rather than per-line so YAML
# overrides can target a specific platform without inheriting siblings.

_CISCO_DEVICE_TYPES = ("cisco_ios", "cisco_nxos", "cisco_xr")

CISCO_GUARDRAILS: tuple[Guardrail, ...] = (
    Guardrail(
        # `write erase` zeroes the startup-config. After the next reload
        # the device boots with no config -- recovery requires console.
        name="cisco-write-erase",
        description="Erases startup-config; next reboot brings the device up unconfigured.",
        # Anchored to the start so a comment containing "write erase" in
        # an output capture being re-played doesn't match.
        pattern=r"^\s*(write\s+erase|erase\s+startup-config)\b",
        device_types=_CISCO_DEVICE_TYPES,
        severity=GuardrailSeverity.BLOCK,
    ),
    Guardrail(
        # ``reload`` triggers a reboot. Recoverable but disruptive --
        # confirm is the right ladder rung.
        name="cisco-reload",
        description="Reboots the device; traffic-impacting on production hardware.",
        # Match ``reload``, ``reload in 5``, ``reload at 03:00`` -- not
        # ``no reload`` (which is a config negation, not a reboot).
        pattern=r"^\s*reload(\s|$)",
        device_types=_CISCO_DEVICE_TYPES,
        severity=GuardrailSeverity.CONFIRM,
    ),
    Guardrail(
        # ``delete /force flash:foo`` etc. The /force variant skips the
        # interactive prompt the device would otherwise add.
        name="cisco-delete-force",
        description="Deletes a flash file with /force, bypassing the interactive prompt.",
        pattern=r"^\s*delete\s+/(force|recursive)\b",
        device_types=_CISCO_DEVICE_TYPES,
        severity=GuardrailSeverity.CONFIRM,
    ),
    Guardrail(
        # ``format flash:`` wipes the device's storage. Catastrophic.
        name="cisco-format-flash",
        description="Formats the device's flash storage; destroys IOS image and config.",
        pattern=r"^\s*format\s+(flash|bootflash|disk\d+):",
        device_types=_CISCO_DEVICE_TYPES,
        severity=GuardrailSeverity.BLOCK,
    ),
    Guardrail(
        # ``no router bgp 65000`` removes the entire BGP process. Other
        # ``no router xxx`` are similarly destructive.
        name="cisco-no-router",
        description="Removes an entire routing-protocol instance.",
        pattern=r"^\s*no\s+router\s+(bgp|ospf|isis|eigrp|rip)\b",
        device_types=_CISCO_DEVICE_TYPES,
        severity=GuardrailSeverity.CONFIRM,
    ),
    Guardrail(
        # ``no ip routing`` / ``no ipv6 unicast-routing`` shuts off
        # forwarding for the whole box.
        name="cisco-no-routing",
        description="Disables IPv4/IPv6 forwarding device-wide.",
        pattern=r"^\s*no\s+(ip\s+routing|ipv6\s+unicast-routing)\b",
        device_types=_CISCO_DEVICE_TYPES,
        severity=GuardrailSeverity.CONFIRM,
    ),
    Guardrail(
        # ``boot system`` rewrites the boot variable. Wrong value here
        # means the next reload doesn't come up cleanly.
        name="cisco-boot-system",
        description="Rewrites the boot variable; next reload depends on this being correct.",
        pattern=r"^\s*boot\s+system\s+",
        device_types=_CISCO_DEVICE_TYPES,
        severity=GuardrailSeverity.CONFIRM,
    ),
)

# ---------------------------------------------------------------------------
# Juniper JunOS
# ---------------------------------------------------------------------------

JUNOS_GUARDRAILS: tuple[Guardrail, ...] = (
    Guardrail(
        name="junos-request-reboot",
        description="Reboots the routing engine; service-impacting.",
        pattern=r"^\s*request\s+system\s+(reboot|halt|power-off)\b",
        device_types=("juniper_junos",),
        severity=GuardrailSeverity.CONFIRM,
    ),
    Guardrail(
        # ``request system zeroize`` factory-resets the device. Recovery
        # requires console.
        name="junos-zeroize",
        description="Factory-resets the device; recovery requires console access.",
        pattern=r"^\s*request\s+system\s+zeroize\b",
        device_types=("juniper_junos",),
        severity=GuardrailSeverity.BLOCK,
    ),
    Guardrail(
        # ``delete`` at the top of a config session purges everything
        # under the current edit point; ``delete /`` purges the whole
        # candidate config.
        name="junos-delete-root",
        description="Deletes the entire candidate configuration tree.",
        pattern=r"^\s*delete\s*$",
        device_types=("juniper_junos",),
        severity=GuardrailSeverity.CONFIRM,
    ),
)

# ---------------------------------------------------------------------------
# Arista EOS
# ---------------------------------------------------------------------------

EOS_GUARDRAILS: tuple[Guardrail, ...] = (
    Guardrail(
        name="eos-reload",
        description="Reboots the switch.",
        pattern=r"^\s*reload(\s|$)",
        device_types=("arista_eos",),
        severity=GuardrailSeverity.CONFIRM,
    ),
    Guardrail(
        name="eos-write-erase",
        description="Erases startup-config; next reboot brings the device up unconfigured.",
        pattern=r"^\s*(write\s+erase|erase\s+startup-config)\b",
        device_types=("arista_eos",),
        severity=GuardrailSeverity.BLOCK,
    ),
)

# ---------------------------------------------------------------------------
# Linux
# ---------------------------------------------------------------------------
#
# The Linux rules are the trickiest: the surface is huge and shells make
# nearly anything possible. We stick to a small set of "no plausible
# legitimate use over SSH automation" patterns and accept that operators
# can still hose a box with creative pipelines. This is a tripwire, not
# a sandbox.

LINUX_GUARDRAILS: tuple[Guardrail, ...] = (
    Guardrail(
        # ``rm -rf /`` and close cousins. We catch the GNU-coreutils
        # spelling and a few common typos.
        name="linux-rm-rootfs",
        description="rm -rf targeting the root filesystem (or close to it).",
        # ``rm`` followed by any combination of -r/-R/-f/--no-preserve-root,
        # then a target that is dangerous to wipe:
        #
        #   * ``/`` standing alone (followed by whitespace or EOL).
        #   * ``/*`` -- the typo'd "everything under root".
        #   * ``~`` standing alone -- wipe entire home dir. Subpaths like
        #     ``~/cache`` are deliberately *not* matched: routine home-dir
        #     cleanup is a legitimate op, and over-flagging it trains
        #     operators to bypass the guardrail wholesale.
        #   * Critical top-level system dirs (``/etc``, ``/usr``, ``/var``,
        #     ``/boot``, ``/bin``, ``/sbin``, ``/lib``, ``/lib64``),
        #     including subpaths -- recursive deletion under any of these
        #     is almost always destructive (think ``/etc/ssh`` or
        #     ``/var/lib/postgresql``). Operators can bypass per-rule for
        #     legitimate config cleanup.
        #
        # ``/tmp/foo`` does NOT match because ``/tmp`` is not in the
        # dangerous-prefix list. We don't try to chase every alias; a
        # determined operator can still bypass us.
        pattern=(
            r"\b(rm)\s+(-[rRfF]+\s+|--recursive\s+|--force\s+|"
            r"--no-preserve-root\s+)+"
            r"(/(?=\s|$)|/\*|~(?=\s|$)|"
            r"/(?:etc|usr|var|boot|bin|sbin|lib|lib64)(?=\s|/|$))"
        ),
        device_types=("linux", "generic"),
        severity=GuardrailSeverity.BLOCK,
    ),
    Guardrail(
        # ``dd ... of=/dev/sda`` overwrites a block device. Catastrophic
        # and almost never what an operator wants over SSH automation.
        name="linux-dd-block-device",
        description="dd writing directly to a block device (/dev/sd*, /dev/nvme*, /dev/hd*).",
        pattern=r"\bdd\b.*\bof=/dev/(sd[a-z]|nvme\d+n\d+|hd[a-z])",
        device_types=("linux", "generic"),
        severity=GuardrailSeverity.BLOCK,
    ),
    Guardrail(
        # ``mkfs.*`` creates a filesystem and destroys whatever was on
        # the target. Less universally fatal than dd-to-disk (could be
        # a fresh partition) so confirm rather than block.
        name="linux-mkfs",
        description="Creates a new filesystem; destroys existing data on the target.",
        pattern=r"\bmkfs\.[a-z0-9]+\b",
        device_types=("linux", "generic"),
        severity=GuardrailSeverity.CONFIRM,
    ),
    Guardrail(
        # ``shutdown``, ``halt``, ``poweroff``, ``reboot`` -- all kill
        # connectivity. We confirm rather than block because rolling
        # reboots are a legitimate ops task.
        name="linux-power-control",
        description="Shuts down, halts, or reboots the host.",
        pattern=r"^\s*(sudo\s+)?(shutdown|halt|poweroff|reboot)(\s|$)",
        device_types=("linux", "generic"),
        severity=GuardrailSeverity.CONFIRM,
    ),
    Guardrail(
        # ``chmod 777 /`` and friends. Specifically root-targeting
        # because chmod 777 ./somefile is benign-ish.
        name="linux-chmod-rootfs",
        description="chmod with permissive bits applied recursively to the root filesystem.",
        pattern=(
            r"^\s*(sudo\s+)?chmod\s+(-R\s+|--recursive\s+)?(0?[0-7]?77|a\+rwx)\s+"
            r"(/|/etc|/usr|/var|/boot)(\s|$)"
        ),
        device_types=("linux", "generic"),
        severity=GuardrailSeverity.BLOCK,
    ),
    Guardrail(
        # ``iptables -F`` / ``nft flush ruleset`` flushes the firewall.
        # Confirm rather than block — sometimes you really do want this
        # mid-incident — but warn loudly.
        name="linux-firewall-flush",
        description="Flushes firewall rules; opens the host until rules are restored.",
        pattern=r"^\s*(sudo\s+)?(iptables\s+-F|nft\s+flush\s+ruleset)\b",
        device_types=("linux", "generic"),
        severity=GuardrailSeverity.CONFIRM,
    ),
)

# ---------------------------------------------------------------------------
# Aggregated registry shipped by default
# ---------------------------------------------------------------------------

BUILTIN_GUARDRAILS: tuple[Guardrail, ...] = (
    *CISCO_GUARDRAILS,
    *JUNOS_GUARDRAILS,
    *EOS_GUARDRAILS,
    *LINUX_GUARDRAILS,
)


def builtin_registry() -> GuardrailRegistry:
    """Construct a fresh :class:`GuardrailRegistry` populated with defaults.

    Returns a *new* registry each call so callers that mutate it (adding
    user-loaded rules) don't accidentally pollute the built-in defaults
    for unrelated callers.
    """
    return GuardrailRegistry(BUILTIN_GUARDRAILS)
