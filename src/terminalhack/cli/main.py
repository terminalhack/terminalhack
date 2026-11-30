"""Top-level Typer CLI for terminalhack.

Subcommands
-----------

* ``inventory list``  - show devices/groups from an inventory.
* ``run``             - run one or more commands against selected devices.
* ``play``            - execute a playbook (YAML) against selected devices.
* ``creds``           - manage secrets in the OS keyring.
* ``logs``            - inspect past sessions and view their logs.
* ``tui``             - launch the interactive TUI (delegates to ``terminalhack.tui``).
* ``diff``            - compare command output across devices in a recorded session.
* ``web``             - launch the local web GUI (delegates to ``terminalhack.web``).

The CLI is intentionally async-aware: subcommands that need async work
build a small ``main()`` coroutine and run it via :func:`asyncio.run`.
This keeps the surface easy to test (just ``await main(...)``) while
giving users a normal blocking command.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from terminalhack import __version__
from terminalhack.auth.credentials import (
    CredentialResolver,
    delete_secret,
    store_secret,
)
from terminalhack.cli.guardrails import (
    build_guardrail_policy,
    collect_guardrail_kwargs,
    load_guardrail_registry,
)
from terminalhack.cli.render import LiveConsoleRenderer, make_default_console
from terminalhack.diff import (
    CommandSlice,
    all_pairs,
    extract_slices,
    fanout_pairs,
    find_slice,
    render_side_by_side,
    render_summary,
    render_unified,
)
from terminalhack.errors import PlaybookError, TerminalhackError
from terminalhack.exec.engine import make_plan, run_plan
from terminalhack.exec.sinks import EventSink
from terminalhack.highlight import (
    HighlightRuleSet,
    default_rules,
    load_rules_from_file,
)
from terminalhack.inventory import Inventory, load_inventory, select_devices
from terminalhack.inventory.models import Device
from terminalhack.playbook import (
    PlaybookModel,
    PlaybookRunOptions,
    PlaybookRunResult,
    load_playbook_from_path,
    run_playbook,
)
from terminalhack.ssh.client import ConnectOptions, HostKeyPolicy
from terminalhack.ssh.pool import ConnectionPool
from terminalhack.storage import LogStorageSink, SessionIndex
from terminalhack.utils.logging import configure_logging, get_logger
from terminalhack.utils.paths import data_dir, sessions_dir

app = typer.Typer(
    name="terminalhack",
    help="Multi-device SSH operations toolkit (CLI + TUI).",
    no_args_is_help=True,
    add_completion=True,
)
inventory_app = typer.Typer(name="inventory", help="Inspect inventory files.", no_args_is_help=True)
creds_app = typer.Typer(name="creds", help="Manage secrets in the OS keyring.", no_args_is_help=True)
logs_app = typer.Typer(name="logs", help="Browse past session logs.", no_args_is_help=True)

app.add_typer(inventory_app)
app.add_typer(creds_app)
app.add_typer(logs_app)

_log = get_logger(__name__)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"terminalhack {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    verbose: Annotated[
        int,
        typer.Option("-v", "--verbose", count=True, help="Increase log verbosity (-vv for debug)."),
    ] = 0,
    quiet: Annotated[
        bool,
        typer.Option("-q", "--quiet", help="Suppress informational logs."),
    ] = False,
    json_logs: Annotated[
        bool,
        typer.Option("--json-logs", help="Emit JSON-formatted logs to stderr."),
    ] = False,
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = None,
) -> None:
    """Global options applied to every subcommand."""
    if quiet:
        level = "ERROR"
    elif verbose >= 2:
        level = "DEBUG"
    elif verbose == 1:
        level = "INFO"
    else:
        level = "WARNING"
    configure_logging(level=level, json_logs=json_logs)


# ---------------------------------------------------------------------------
# inventory
# ---------------------------------------------------------------------------


def _load(inventory_path: Path) -> Inventory:
    try:
        return load_inventory(inventory_path)
    except TerminalhackError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc


@inventory_app.command("list")
def inventory_list(
    inventory: Annotated[
        Path,
        typer.Option("-i", "--inventory", help="Path to inventory YAML.", exists=True),
    ],
    selector: Annotated[
        str | None,
        typer.Option("-s", "--select", help="Selector expression (e.g. 'g:edge,!t:lab')."),
    ] = None,
    show_groups: Annotated[
        bool,
        typer.Option("--groups/--no-groups", help="Include group summary table."),
    ] = True,
) -> None:
    """List devices (and groups) in an inventory."""
    inv = _load(inventory)
    console = Console()

    if selector:
        try:
            devices = select_devices(inv, selector)
        except TerminalhackError as exc:
            typer.echo(f"error: {exc}", err=True)
            raise typer.Exit(code=2) from exc
    else:
        devices = inv.devices

    table = Table(title=f"Devices ({len(devices)})", show_lines=False, header_style="bold cyan")
    table.add_column("name", no_wrap=True)
    table.add_column("host")
    table.add_column("port", justify="right")
    table.add_column("user")
    table.add_column("type")
    table.add_column("tags")
    table.add_column("jump")
    for d in devices:
        table.add_row(
            d.name,
            d.host,
            str(d.port),
            d.username or "(default)",
            d.device_type,
            ",".join(d.tags) or "-",
            f"{d.jump_host.username}@{d.jump_host.host}" if d.jump_host else "-",
        )
    console.print(table)

    if show_groups and inv.groups:
        gtable = Table(title=f"Groups ({len(inv.groups)})", header_style="bold magenta")
        gtable.add_column("group", no_wrap=True)
        gtable.add_column("devices", justify="right")
        gtable.add_column("members", overflow="fold")
        for g in inv.groups:
            gtable.add_row(
                g.name,
                str(len(g.devices)),
                ", ".join(d.name for d in g.devices) or "-",
            )
        console.print(gtable)


# ---------------------------------------------------------------------------
# creds
# ---------------------------------------------------------------------------


@creds_app.command("set")
def creds_set(
    identifier: Annotated[str, typer.Argument(help="Identifier referenced from inventory.")],
    value: Annotated[
        str | None,
        typer.Option(
            "--value",
            help="Secret value. If omitted, prompt securely on stdin.",
        ),
    ] = None,
) -> None:
    """Store a secret in the OS keyring."""
    if value is None:
        import getpass

        value = getpass.getpass(f"Secret for {identifier}: ")
    try:
        store_secret(identifier, value)
    except TerminalhackError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"stored: {identifier}")


@creds_app.command("delete")
def creds_delete(
    identifier: Annotated[str, typer.Argument(help="Identifier to remove.")],
) -> None:
    """Delete a secret from the OS keyring."""
    try:
        existed = delete_secret(identifier)
    except TerminalhackError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"{'deleted' if existed else 'not found'}: {identifier}")


# ---------------------------------------------------------------------------
# run / exec
# ---------------------------------------------------------------------------


@app.command("run")
def run_command(
    inventory: Annotated[
        Path,
        typer.Option("-i", "--inventory", help="Inventory YAML file.", exists=True),
    ],
    commands: Annotated[
        list[str],
        typer.Argument(
            help="Command(s) to run on each selected device. Repeat for multiple.",
            metavar="COMMAND...",
        ),
    ],
    selector: Annotated[
        str | None,
        typer.Option(
            "-s",
            "--select",
            help="Selector (g:NAME, t:TAG, NAME, *) - mutually exclusive with --group/--device.",
        ),
    ] = None,
    group: Annotated[
        list[str] | None,
        typer.Option("-g", "--group", help="Target one or more groups."),
    ] = None,
    device: Annotated[
        list[str] | None,
        typer.Option("-d", "--device", help="Target one or more devices by name."),
    ] = None,
    concurrency: Annotated[
        int,
        typer.Option("-c", "--concurrency", min=1, max=512, help="Max parallel devices."),
    ] = 16,
    connect_timeout: Annotated[
        float,
        typer.Option("--connect-timeout", min=1.0, help="SSH connect timeout (seconds)."),
    ] = 15.0,
    command_timeout: Annotated[
        float,
        typer.Option("--command-timeout", min=1.0, help="Per-command timeout (seconds)."),
    ] = 300.0,
    pty: Annotated[
        bool,
        typer.Option("--pty/--no-pty", help="Allocate a pty (needed for some Cisco devices)."),
    ] = False,
    insecure_no_host_key_check: Annotated[
        bool,
        typer.Option(
            "--insecure-no-host-key-check",
            help="Disable SSH host key verification (DANGEROUS; only for labs).",
        ),
    ] = False,
    stop_on_error: Annotated[
        bool,
        typer.Option("--stop-on-error", help="Cancel remaining devices on first failure."),
    ] = False,
    label: Annotated[
        str,
        typer.Option("--label", help="Optional human-friendly session label for logs."),
    ] = "",
    no_log: Annotated[
        bool,
        typer.Option("--no-log", help="Skip persistent log writing (useful for dry runs)."),
    ] = False,
    highlight: Annotated[
        str,
        typer.Option(
            "--highlight",
            help=(
                "Output highlighting mode: 'default' uses bundled rules, 'off' "
                "disables, or pass a path to a YAML rules file."
            ),
        ),
    ] = "default",
) -> None:
    """Run one or more commands against the selected devices."""
    inv = _load(inventory)
    devices = _resolve_targets(inv, selector=selector, groups=group, devices=device)
    if not devices:
        typer.echo("no devices matched the selection", err=True)
        raise typer.Exit(code=2)

    rules = _resolve_highlight_rules(highlight)

    options = ConnectOptions(
        connect_timeout=connect_timeout,
        command_timeout=command_timeout,
        pty=pty,
        host_key_policy=(
            HostKeyPolicy.INSECURE_NO_CHECK if insecure_no_host_key_check else HostKeyPolicy.STRICT
        ),
    )
    plan = make_plan(devices, commands, label=label, stop_on_error=stop_on_error)
    resolver = CredentialResolver()

    async def main() -> int:
        renderer = LiveConsoleRenderer(
            console=make_default_console(), highlight_rules=rules
        )
        sinks: list[EventSink] = [renderer]
        if not no_log:
            from terminalhack.plugins import run_sinks

            sinks.append(LogStorageSink())
            sinks.extend(run_sinks(inventory=inv, data_root=data_dir(), background=False))
        async with ConnectionPool(
            inv, resolver, options=options, max_concurrency=concurrency
        ) as pool:
            result = await run_plan(pool, plan, sinks, max_concurrency=concurrency)
        # Final summary line for grep-friendly logs.
        sys.stderr.write(
            f"\nsession {result.session_id} done: "
            f"ok={len(result.success_devices)} fail={len(result.failed_devices)} "
            f"duration={result.duration_seconds:.2f}s\n"
        )
        return 0 if result.succeeded else 1

    try:
        raise typer.Exit(code=asyncio.run(main()))
    except KeyboardInterrupt:
        typer.echo("\ncancelled", err=True)
        raise typer.Exit(code=130) from None
    except TerminalhackError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


# ---------------------------------------------------------------------------
# logs
# ---------------------------------------------------------------------------


@logs_app.command("list")
def logs_list(
    limit: Annotated[int, typer.Option("--limit", min=1, max=1000)] = 25,
) -> None:
    """List recent sessions."""
    index = SessionIndex()
    try:
        sessions = index.list_sessions(limit=limit)
    finally:
        index.close()
    if not sessions:
        typer.echo("no sessions yet")
        return

    console = Console()
    table = Table(header_style="bold cyan", title=f"Recent sessions ({len(sessions)})")
    table.add_column("session id", no_wrap=True)
    table.add_column("started", no_wrap=True)
    table.add_column("label")
    table.add_column("devices", justify="right")
    table.add_column("ok", justify="right")
    table.add_column("fail", justify="right")
    table.add_column("dur (s)", justify="right")
    for s in sessions:
        table.add_row(
            s["id"][:12] + "…",
            s["started_at"],
            s.get("label") or "-",
            str(len(s.get("devices", []))),
            str(s.get("success_count", 0)),
            str(s.get("failed_count", 0)),
            f"{s.get('duration_sec', 0):.2f}",
        )
    console.print(table)
    console.print(f"[dim]data dir: {data_dir()}[/dim]")


@logs_app.command("show")
def logs_show(
    session_id: Annotated[str, typer.Argument(help="Session id (or unique prefix).")],
    device: Annotated[
        str | None,
        typer.Option("-d", "--device", help="Show only this device's log."),
    ] = None,
) -> None:
    """Show the manifest and per-device log paths for a session."""
    index = SessionIndex()
    try:
        full_id = _resolve_session_id(index, session_id)
        meta = index.get_session(full_id)
        if meta is None:
            typer.echo(f"session not found: {session_id}", err=True)
            raise typer.Exit(code=2)
        devices = index.list_devices(full_id)
    finally:
        index.close()

    console = Console()
    console.print(
        f"[bold cyan]session[/bold cyan] {meta['id']}  "
        f"label={meta['label'] or '-'}  "
        f"started={meta['started_at']}  "
        f"ended={meta['ended_at'] or '(in flight)'}\n"
        f"commands: {meta['commands']}\n"
    )
    table = Table(header_style="bold magenta")
    table.add_column("device")
    table.add_column("status")
    table.add_column("log path")
    for d in devices:
        if device and d["device"] != device:
            continue
        status = "ok" if d["success"] else "fail" if d["success"] is False else "?"
        table.add_row(d["device"], status, d["log_path"] or "-")
    console.print(table)
    console.print(f"[dim]session dir: {sessions_dir() / full_id}[/dim]")


@logs_app.command("tail")
def logs_tail(
    session_id: Annotated[str, typer.Argument(help="Session id (or unique prefix).")],
    device: Annotated[str, typer.Option("-d", "--device", help="Device name.")],
    lines: Annotated[int, typer.Option("-n", "--lines", min=1, max=100000)] = 200,
) -> None:
    """Print the last N lines of a device's log."""
    index = SessionIndex()
    try:
        full_id = _resolve_session_id(index, session_id)
        devices = {d["device"]: d for d in index.list_devices(full_id)}
    finally:
        index.close()

    entry = devices.get(device)
    if entry is None or not entry.get("log_path"):
        typer.echo(f"no log for device {device!r} in session {full_id}", err=True)
        raise typer.Exit(code=2)
    path = Path(entry["log_path"])
    if not path.exists():
        typer.echo(f"log file missing: {path}", err=True)
        raise typer.Exit(code=2)
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            tail = fh.readlines()[-lines:]
    except OSError as exc:
        typer.echo(f"cannot read {path}: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    sys.stdout.writelines(tail)


# ---------------------------------------------------------------------------
# tui
# ---------------------------------------------------------------------------


@app.command("tui")
def tui(
    inventory: Annotated[
        Path,
        typer.Option("-i", "--inventory", help="Inventory YAML file.", exists=True),
    ],
    concurrency: Annotated[
        int,
        typer.Option(
            "-c",
            "--concurrency",
            min=1,
            max=256,
            help="Maximum concurrent SSH sessions per run.",
        ),
    ] = 16,
    highlight: Annotated[
        str,
        typer.Option(
            "--highlight",
            help=(
                "Output highlighting mode at startup: 'default', 'off', or path "
                "to a YAML rules file. Toggle at runtime with F3."
            ),
        ),
    ] = "default",
) -> None:
    """Launch the interactive TUI."""
    try:
        from terminalhack.tui.app import TerminalhackApp
    except ImportError as exc:  # pragma: no cover - exercised when extras missing
        typer.echo(f"TUI unavailable: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    inv = _load(inventory)
    if not inv.devices:
        typer.echo("inventory contains no devices", err=True)
        raise typer.Exit(code=2)
    rules = _resolve_highlight_rules(highlight)
    TerminalhackApp(inv, concurrency=concurrency, highlight_rules=rules).run()


# ---------------------------------------------------------------------------
# web (local GUI)
# ---------------------------------------------------------------------------


# Hosts considered "loopback" for the no-auth shortcut. We keep this list
# explicit (rather than reaching for ``ipaddress.ip_address(...).is_loopback``)
# so an operator who literally types ``--host localhost`` is treated the same
# as ``127.0.0.1`` without surprising DNS-resolution side effects.
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _is_loopback_bind(host: str) -> bool:
    """Return True when binding to ``host`` is safe without auth.

    Only literal loopback addresses qualify. Anything else — including
    ``0.0.0.0``, ``::``, a LAN IP, or a hostname that *might* resolve to
    loopback — is treated as "exposed" so the operator must opt in to a
    token. This refuses-to-fail-open posture matters: silently dropping
    the auth requirement for an ambiguous bind is the kind of mistake
    that turns a workstation tool into a foot-gun on a shared network.
    """
    return host.strip().lower() in _LOOPBACK_HOSTS


_DEFAULT_WEB_INVENTORY_YAML = """\
defaults:
  port: 22
  username: admin
  device_type: linux
  auth:
    use_agent: true

groups: {}
"""


def _ensure_default_web_inventory(default_path: Path) -> Path:
    """Ensure ``default_path`` exists for zero-flag ``terminalhack web`` startup."""
    if default_path.exists():
        return default_path
    example_path = Path("examples/inventory.yaml")
    if example_path.is_file():
        default_path.write_text(
            example_path.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    else:
        default_path.write_text(_DEFAULT_WEB_INVENTORY_YAML, encoding="utf-8")
    typer.echo(
        f"terminalhack web: created starter inventory at {default_path}",
        err=True,
    )
    return default_path


@app.command("web")
def web(
    inventory: Annotated[
        Path | None,
        typer.Option(
            "-i",
            "--inventory",
            help=(
                "Inventory YAML file. Defaults to inventory.local.yaml "
                "(auto-created if missing)."
            ),
            exists=True,
        ),
    ] = None,
    host: Annotated[
        str,
        typer.Option(
            "--host",
            "-H",
            help=(
                "Interface to bind. ``127.0.0.1`` (default) keeps the GUI "
                "loopback-only and skips authentication; anything else "
                "requires a token (auto-generated unless ``--token`` is set)."
            ),
        ),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option(
            "--port",
            "-P",
            min=1,
            max=65535,
            help="TCP port for the web server.",
        ),
    ] = 8765,
    token: Annotated[
        str | None,
        typer.Option(
            "--token",
            help=(
                "Bearer token required for every request. Defaults to a "
                "random 32-byte URL-safe value when binding to a non-"
                "loopback interface; ignored on loopback unless explicitly "
                "given."
            ),
        ),
    ] = None,
    no_auth: Annotated[
        bool,
        typer.Option(
            "--no-auth",
            help=(
                "Force-disable authentication even on a non-loopback bind. "
                "Refuse to use unless you fully understand the exposure."
            ),
        ),
    ] = False,
    open_browser: Annotated[
        bool,
        typer.Option(
            "--open/--no-open",
            help="Open the GUI in the default browser after the server is ready.",
        ),
    ] = False,
    guardrails_file: Annotated[
        list[Path] | None,
        typer.Option(
            "--guardrails-file",
            help=(
                "Path to a YAML file with extra guardrails layered on top of "
                "the built-ins. Repeatable. Files are loaded in order; name "
                "collisions abort startup before the server binds. Surfaces "
                "in the /guardrails page so operators can audit which rules "
                "are active for this run."
            ),
            exists=True,
            dir_okay=False,
            readable=True,
        ),
    ] = None,
) -> None:
    """Launch the local web GUI (FastAPI + HTMX, left-pane navigation).

    The default bind is loopback-only and skips authentication so the
    common single-operator workflow is one short command. Binding to a
    different interface promotes the GUI from "personal tool" to "shared
    surface", and we mint a token automatically (or accept ``--token``)
    to make sure that promotion is deliberate.

    The guardrail registry is built up-front (built-ins +
    ``--guardrails-file``) and stashed on the app state. The
    ``/guardrails`` page reads from that frozen registry rather than
    re-loading on every request, so changes to extension files require
    a server restart — same posture as the inventory file, and for the
    same reason: half-edited YAML during a save would otherwise confuse
    operators with phantom rule changes.
    """
    import secrets

    # Lazy import keeps `terminalhack --help` snappy and avoids paying
    # the FastAPI startup cost for non-web subcommands.
    try:
        import uvicorn

        from terminalhack.web.app import create_app
        from terminalhack.web.state import AppState
    except ImportError as exc:  # pragma: no cover - defensive
        typer.echo(f"web GUI unavailable: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    resolved_inventory = (
        inventory
        if inventory is not None
        else _ensure_default_web_inventory(Path("inventory.local.yaml"))
    )
    inv = _load(resolved_inventory)
    if not inv.devices:
        # The web UI degrades gracefully with zero devices, but warning
        # the operator avoids the "why is everything empty?" support
        # round-trip that is otherwise inevitable on a fresh install.
        typer.echo(
            "warning: inventory contains no devices; the GUI will start but "
            "most pages will be empty.",
            err=True,
        )

    # Build the guardrail registry *before* binding the socket: missing
    # extension files or rule-name collisions are CLI usage errors that
    # should abort with a clear message, not appear half-way through a
    # serving request. ``load_guardrail_registry`` already raises
    # ``typer.Exit(code=2)`` with a friendly error; we let that propagate.
    guardrail_registry = load_guardrail_registry(tuple(guardrails_file or ()))

    loopback = _is_loopback_bind(host)
    effective_token: str | None
    if no_auth:
        if not loopback:
            typer.echo(
                f"refusing --no-auth on non-loopback bind ({host}); "
                "either bind to 127.0.0.1/::1 or remove --no-auth.",
                err=True,
            )
            raise typer.Exit(code=2)
        effective_token = None
    elif loopback:
        # Loopback ⇒ honour an explicit token if given, otherwise stay open.
        effective_token = token
    else:
        # Off-loopback ⇒ a token is mandatory; generate one if missing.
        effective_token = token or secrets.token_urlsafe(32)

    state = AppState(
        inventory=inv,
        inventory_path=resolved_inventory.resolve(),
        sessions_dir=sessions_dir(),
        index_db_path=data_dir() / "index.sqlite3",
        token=effective_token,
        bind_host=host,
        bind_port=port,
        guardrail_registry=guardrail_registry,
    )
    fastapi_app = create_app(state)

    base_url = f"http://{host}:{port}"
    typer.echo(f"terminalhack web: serving {resolved_inventory} on {base_url}")
    if effective_token is not None:
        # Token printed once on stdout so the operator can paste it into
        # the login form; we deliberately do not log it on every request.
        typer.echo(f"  auth token: {effective_token}")
        typer.echo(f"  login URL : {base_url}/auth/login")
    else:
        typer.echo("  authentication: disabled (loopback bind)")

    if open_browser:
        # Best-effort: webbrowser failing should never crash the server.
        try:
            import webbrowser

            webbrowser.open(base_url, new=2)
        except Exception as exc:  # pragma: no cover - environment dependent
            typer.echo(f"  could not open browser: {exc}", err=True)

    # ``log_level="warning"`` mirrors the rest of the CLI's quiet-by-default
    # posture — the request log goes to structlog from inside the app
    # itself, so uvicorn's noisy access log would otherwise duplicate it.
    uvicorn.run(
        fastapi_app,
        host=host,
        port=port,
        log_level="warning",
        # Reload/workers intentionally omitted: this is a personal tool,
        # not a fleet-scale service, and reload would re-import the
        # inventory in the worker process and confuse operators.
    )


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------


_DIFF_VIEW_CHOICES = ("unified", "side-by-side", "summary")


@app.command("diff")
def diff_command(
    session_id: Annotated[
        str,
        typer.Argument(help="Session id (or unique prefix)."),
    ],
    command: Annotated[
        str,
        typer.Option(
            "-c",
            "--command",
            help=(
                "Command to diff: integer sequence (e.g. '0') OR substring "
                "matching exactly one recorded command. Default: '0'."
            ),
        ),
    ] = "0",
    devices: Annotated[
        str | None,
        typer.Option(
            "-d",
            "--devices",
            help=(
                "Comma-separated subset of devices to include "
                "(default: all devices in the session)."
            ),
        ),
    ] = None,
    base: Annotated[
        str | None,
        typer.Option(
            "-b",
            "--base",
            help=(
                "Device to use as the diff baseline (fan-out N-1 pairs). "
                "If omitted, all NxM pairs are computed."
            ),
        ),
    ] = None,
    view: Annotated[
        str,
        typer.Option(
            "-V",
            "--view",
            help=f"Output style. One of: {', '.join(_DIFF_VIEW_CHOICES)}.",
        ),
    ] = "unified",
    context: Annotated[
        int,
        typer.Option(
            "-n",
            "--context",
            min=0,
            max=10000,
            help="Lines of context for unified diffs.",
        ),
    ] = 3,
) -> None:
    """Compare command output across devices in a recorded session.

    Reads the per-device log files written by the previous ``run`` (or TUI)
    invocation, parses out the slice for the chosen command on each device,
    and prints a colourised diff. Works fully offline against the local
    session log directory; the SQLite index is only used to discover *which*
    log files belong to the session.
    """
    if view not in _DIFF_VIEW_CHOICES:
        typer.echo(
            f"invalid --view {view!r}; expected one of: {', '.join(_DIFF_VIEW_CHOICES)}",
            err=True,
        )
        raise typer.Exit(code=2)

    index = SessionIndex()
    try:
        full_id = _resolve_session_id(index, session_id)
        meta = index.get_session(full_id)
        if meta is None:
            typer.echo(f"session not found: {session_id}", err=True)
            raise typer.Exit(code=2)
        device_rows = index.list_devices(full_id)
    finally:
        index.close()

    if not device_rows:
        typer.echo(f"session {full_id} has no devices recorded", err=True)
        raise typer.Exit(code=2)

    selected = _select_diff_devices(device_rows, devices)
    if len(selected) < 2:
        typer.echo(
            f"need at least 2 devices to diff (got {len(selected)})", err=True
        )
        raise typer.Exit(code=2)

    if base is not None and base not in {d["device"] for d in selected}:
        typer.echo(
            f"--base device {base!r} is not among the selected devices: "
            f"{[d['device'] for d in selected]}",
            err=True,
        )
        raise typer.Exit(code=2)

    seq, resolved_cmd = _resolve_diff_command(meta.get("commands") or [], command)

    sliced: list[tuple[str, CommandSlice]] = []
    skipped: list[tuple[str, str]] = []
    for row in selected:
        name = row["device"]
        log_path = row.get("log_path") or ""
        if not log_path:
            skipped.append((name, "no log path recorded"))
            continue
        path = Path(log_path)
        if not path.exists():
            skipped.append((name, f"log file missing: {path}"))
            continue
        try:
            slices = extract_slices(path)
        except TerminalhackError as exc:
            skipped.append((name, str(exc)))
            continue
        slice_ = find_slice(slices, seq=seq)
        if slice_ is None:
            skipped.append((name, f"no recorded output for seq={seq}"))
            continue
        if resolved_cmd and slice_.command != resolved_cmd:
            skipped.append(
                (
                    name,
                    f"command mismatch: log has {slice_.command!r}, "
                    f"session metadata has {resolved_cmd!r}",
                )
            )
            continue
        sliced.append((name, slice_))

    out_console = Console()
    err_console = Console(stderr=True, force_terminal=sys.stderr.isatty())
    for name, reason in skipped:
        err_console.print(f"[yellow]skip {name}:[/yellow] {reason}")

    if len(sliced) < 2:
        typer.echo(
            f"need at least 2 devices with recorded output for seq={seq} "
            f"(got {len(sliced)} after skips)",
            err=True,
        )
        raise typer.Exit(code=2)

    if view == "summary":
        pairs = all_pairs(sliced, context=context)
        render_summary(out_console, pairs)
        return

    if base is not None:
        base_slice = next((s for n, s in sliced if n == base), None)
        if base_slice is None:
            err_console.print(
                f"[yellow]warn:[/yellow] base device {base!r} had no parseable "
                f"output for seq={seq}; falling back to all-pairs view"
            )
            pairs = all_pairs(sliced, context=context)
        else:
            others = [(n, s) for n, s in sliced if n != base]
            pairs = fanout_pairs(base, base_slice, others, context=context)
    else:
        pairs = all_pairs(sliced, context=context)

    if not pairs:
        typer.echo("no diff pairs produced", err=True)
        raise typer.Exit(code=2)

    renderer = render_unified if view == "unified" else render_side_by_side
    for pair in pairs:
        renderer(out_console, pair)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _resolve_targets(
    inv: Inventory,
    *,
    selector: str | None,
    groups: list[str] | None,
    devices: list[str] | None,
) -> tuple[Device, ...]:
    """Resolve target devices from CLI options.

    Precedence:
      1. ``--select`` if provided.
      2. ``--group`` and ``--device`` (combined; deduplicated).
      3. Otherwise: error (require explicit selection - never run on all by accident).
    """
    if selector and (groups or devices):
        raise typer.BadParameter(
            "use either --select OR --group/--device, not both"
        )
    if selector:
        try:
            return select_devices(inv, selector)
        except TerminalhackError as exc:
            typer.echo(f"error: {exc}", err=True)
            raise typer.Exit(code=2) from exc

    if not groups and not devices:
        raise typer.BadParameter(
            "no devices selected; pass --device, --group, or --select '*' to target all"
        )

    parts: list[str] = []
    if groups:
        parts.extend(f"g:{g}" for g in groups)
    if devices:
        parts.extend(devices)
    expr = ",".join(parts)
    try:
        return select_devices(inv, expr)
    except TerminalhackError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc


def _resolve_highlight_rules(spec: str) -> HighlightRuleSet | None:
    """Translate the ``--highlight`` flag into a rule set (or ``None``).

    Accepted values:
      * ``"off"`` - no highlighting (returns ``None``).
      * ``"default"`` - bundled defaults (returns :func:`default_rules`).
      * Any other value is treated as a filesystem path to a YAML rules file.
    """
    value = spec.strip()
    if value.lower() == "off":
        return None
    if value.lower() == "default":
        return default_rules()
    try:
        return load_rules_from_file(value)
    except TerminalhackError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc


def _resolve_session_id(index: SessionIndex, prefix: str) -> str:
    sessions = index.list_sessions(limit=500)
    matches = [str(s["id"]) for s in sessions if str(s["id"]).startswith(prefix)]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise typer.Exit(code=2)
    if len(matches) > 1:
        typer.echo(f"ambiguous session prefix {prefix!r}: matches {matches}", err=True)
        raise typer.Exit(code=2)
    return matches[0]


def _select_diff_devices(
    device_rows: list[dict[str, Any]], devices_arg: str | None
) -> list[dict[str, Any]]:
    """Filter ``device_rows`` by an optional comma-separated allow-list."""
    if not devices_arg:
        return device_rows
    wanted = {n.strip() for n in devices_arg.split(",") if n.strip()}
    if not wanted:
        return device_rows
    by_name = {row["device"]: row for row in device_rows}
    missing = sorted(wanted - by_name.keys())
    if missing:
        typer.echo(
            f"unknown device(s) in session: {missing}; "
            f"available: {sorted(by_name)}",
            err=True,
        )
        raise typer.Exit(code=2)
    return [by_name[n] for n in sorted(wanted)]


def _resolve_diff_command(
    commands: list[str], spec: str
) -> tuple[int, str]:
    """Resolve the ``--command`` flag to ``(seq, command_string)``.

    ``spec`` is either:

    * an integer string (interpreted as a 0-based sequence number), or
    * a substring that matches exactly one entry in ``commands``.
    """
    spec = spec.strip()
    if not spec:
        typer.echo("empty --command argument", err=True)
        raise typer.Exit(code=2)

    if spec.isdigit() or (spec.startswith("-") and spec[1:].isdigit()):
        seq = int(spec)
        if seq < 0 or seq >= len(commands):
            typer.echo(
                f"--command seq {seq} out of range; session recorded "
                f"{len(commands)} command(s):",
                err=True,
            )
            for i, c in enumerate(commands):
                typer.echo(f"  [{i}] {c}", err=True)
            raise typer.Exit(code=2)
        return seq, commands[seq]

    matches = [
        (i, c) for i, c in enumerate(commands) if spec.lower() in c.lower()
    ]
    if not matches:
        typer.echo(f"--command {spec!r} matches no recorded command:", err=True)
        for i, c in enumerate(commands):
            typer.echo(f"  [{i}] {c}", err=True)
        raise typer.Exit(code=2)
    if len(matches) > 1:
        typer.echo(
            f"--command {spec!r} is ambiguous; matches:", err=True
        )
        for i, c in matches:
            typer.echo(f"  [{i}] {c}", err=True)
        raise typer.Exit(code=2)
    return matches[0]


# ---------------------------------------------------------------------------
# play (playbook engine)
# ---------------------------------------------------------------------------


@app.command("play")
def play_command(
    playbook_path: Annotated[
        Path,
        typer.Argument(
            help="Playbook YAML file to execute.",
            exists=True,
            dir_okay=False,
            readable=True,
            metavar="PLAYBOOK",
        ),
    ],
    inventory: Annotated[
        Path,
        typer.Option("-i", "--inventory", help="Inventory YAML file.", exists=True),
    ],
    selector: Annotated[
        str | None,
        typer.Option(
            "-s",
            "--select",
            help=(
                "Selector (g:NAME, t:TAG, NAME, *) - mutually exclusive with "
                "--group/--device. Overrides the playbook's own 'selectors:'."
            ),
        ),
    ] = None,
    group: Annotated[
        list[str] | None,
        typer.Option(
            "-g",
            "--group",
            help="Target one or more groups. Overrides the playbook's 'selectors:'.",
        ),
    ] = None,
    device: Annotated[
        list[str] | None,
        typer.Option(
            "-d",
            "--device",
            help="Target one or more devices by name. Overrides the playbook's 'selectors:'.",
        ),
    ] = None,
    extra_vars: Annotated[
        list[str] | None,
        typer.Option(
            "--var",
            "-V",
            help=(
                "Override a playbook variable as KEY=VALUE. Repeatable. "
                "Values are passed through as strings - apply Jinja filters "
                "(e.g. ``| to_int``) in the template if you need typing."
            ),
            metavar="KEY=VALUE",
        ),
    ] = None,
    tags: Annotated[
        list[str] | None,
        typer.Option(
            "--tags",
            help=(
                "Only run steps tagged with one of these. Comma-separated or "
                "repeatable. The 'always' tag is honoured implicitly."
            ),
        ),
    ] = None,
    skip_tags: Annotated[
        list[str] | None,
        typer.Option(
            "--skip-tags",
            help=(
                "Skip steps tagged with any of these. Comma-separated or "
                "repeatable. Wins over --tags (even 'always')."
            ),
        ),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help=(
                "Render templates and evaluate when-clauses without opening "
                "any SSH sessions or running handlers."
            ),
        ),
    ] = False,
    concurrency: Annotated[
        int,
        typer.Option("-c", "--concurrency", min=1, max=512, help="Max parallel devices."),
    ] = 16,
    connect_timeout: Annotated[
        float,
        typer.Option("--connect-timeout", min=1.0, help="SSH connect timeout (seconds)."),
    ] = 15.0,
    command_timeout: Annotated[
        float,
        typer.Option(
            "--command-timeout",
            min=1.0,
            help=(
                "Outer per-command timeout (seconds). Per-step 'timeout:' values "
                "always apply on top of this."
            ),
        ),
    ] = 300.0,
    pty: Annotated[
        bool,
        typer.Option("--pty/--no-pty", help="Allocate a pty (needed for some Cisco devices)."),
    ] = False,
    insecure_no_host_key_check: Annotated[
        bool,
        typer.Option(
            "--insecure-no-host-key-check",
            help="Disable SSH host key verification (DANGEROUS; only for labs).",
        ),
    ] = False,
    stop_on_device_failure: Annotated[
        bool,
        typer.Option(
            "--stop-on-device-failure",
            help="Cancel remaining devices on the first aborting device.",
        ),
    ] = False,
    label: Annotated[
        str,
        typer.Option(
            "--label",
            help="Optional human-friendly session label (defaults to playbook.name).",
        ),
    ] = "",
    no_log: Annotated[
        bool,
        typer.Option("--no-log", help="Skip persistent log writing (useful for dry runs)."),
    ] = False,
    highlight: Annotated[
        str,
        typer.Option(
            "--highlight",
            help=(
                "Output highlighting mode: 'default' uses bundled rules, 'off' "
                "disables, or pass a path to a YAML rules file."
            ),
        ),
    ] = "default",
    guardrails: Annotated[
        bool,
        typer.Option(
            "--guardrails/--no-guardrails",
            help=(
                "Enable dangerous-command guardrails (default ON). When off, "
                "no rules are evaluated — use only when you've audited the "
                "playbook by hand and need to override a stuck check."
            ),
        ),
    ] = True,
    guardrails_file: Annotated[
        list[Path] | None,
        typer.Option(
            "--guardrails-file",
            help=(
                "Path to a YAML file with extra guardrails layered on top of "
                "the built-ins. Repeatable. Files are loaded in order; name "
                "collisions abort the run before any SSH session opens."
            ),
            exists=True,
            dir_okay=False,
            readable=True,
        ),
    ] = None,
    allow_guardrail: Annotated[
        list[str] | None,
        typer.Option(
            "--allow-guardrail",
            help=(
                "Bypass a guardrail by name (repeatable; comma-separated also "
                "accepted). Use sparingly — typos surface as a usage error so "
                "you can't accidentally mistype away a safety check."
            ),
        ),
    ] = None,
    yes: Annotated[
        bool,
        typer.Option(
            "--yes",
            "-y",
            help=(
                "Auto-confirm every CONFIRM-severity guardrail match. Required "
                "for unattended runs (cron, CI). Hard BLOCK rules are still "
                "enforced; use --allow-guardrail NAME to bypass a specific one."
            ),
        ),
    ] = False,
) -> None:
    """Execute a playbook (YAML) against the selected devices.

    Device selection precedence (first match wins):

    \b
      1. CLI ``--select``
      2. CLI ``--group`` / ``--device``  (combined)
      3. The playbook's own ``selectors:`` field
      4. Otherwise: error - the run is aborted before opening any SSH session.

    The playbook's own ``vars:``, per-step ``vars:``, and ``--var KEY=VALUE``
    overrides are layered in that order on top of inventory group/device vars.

    Guardrails (default on) inspect every rendered command before the SSH
    stream opens. ``CONFIRM`` rules either prompt interactively (TTY) or
    abort (pipe / CI / ``--no-yes``). ``BLOCK`` rules can only be waived
    with ``--allow-guardrail NAME`` for that specific rule.
    """
    inv = _load(inventory)
    try:
        playbook = load_playbook_from_path(playbook_path)
    except PlaybookError as exc:
        typer.echo(f"error loading playbook: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    devices = _resolve_play_targets(
        inv,
        playbook,
        selector=selector,
        groups=group,
        devices=device,
    )
    if not devices:
        typer.echo("no devices matched the selection", err=True)
        raise typer.Exit(code=2)

    rules = _resolve_highlight_rules(highlight)
    extras = _parse_var_pairs(extra_vars)
    tag_tuple = _split_csv(tags)
    skip_tuple = _split_csv(skip_tags)

    # Build the guardrail policy *before* opening any SSH session: failures
    # here (missing extension files, name collisions, unknown bypass names)
    # are CLI usage errors that should abort with a clear message, not show
    # up mid-run after we've already started talking to devices.
    guardrail_policy = build_guardrail_policy(
        **collect_guardrail_kwargs(
            guardrails=guardrails,
            guardrails_file=guardrails_file,
            allow_guardrail=allow_guardrail,
            yes=yes,
        )
    )

    options = ConnectOptions(
        connect_timeout=connect_timeout,
        command_timeout=command_timeout,
        pty=pty,
        host_key_policy=(
            HostKeyPolicy.INSECURE_NO_CHECK if insecure_no_host_key_check else HostKeyPolicy.STRICT
        ),
    )
    run_options = PlaybookRunOptions(
        devices=devices,
        extra_vars=extras,
        tags=tag_tuple,
        skip_tags=skip_tuple,
        dry_run=dry_run,
        max_concurrency=concurrency,
        label=label or playbook.name,
        stop_on_device_failure=stop_on_device_failure,
    )
    resolver = CredentialResolver()

    async def main() -> int:
        renderer = LiveConsoleRenderer(
            console=make_default_console(), highlight_rules=rules
        )
        sinks: list[EventSink] = [renderer]
        # In dry-run mode we skip persistent logs by default - the user just
        # wants to see what *would* happen, not pollute their session history
        # with synthetic output. They can still force it back on with --no-log
        # being absent (i.e. by leaving it unset and not passing --dry-run).
        if not no_log and not dry_run:
            sinks.append(LogStorageSink())
        async with ConnectionPool(
            inv, resolver, options=options, max_concurrency=concurrency
        ) as pool:
            result = await run_playbook(
                pool,
                playbook,
                run_options,
                sinks,
                inventory=inv,
                guardrail_policy=guardrail_policy,
            )
        sys.stderr.write(_format_play_summary(result, dry_run=dry_run))
        return 0 if result.succeeded else 1

    try:
        raise typer.Exit(code=asyncio.run(main()))
    except KeyboardInterrupt:
        typer.echo("\ncancelled", err=True)
        raise typer.Exit(code=130) from None
    except TerminalhackError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


# ---------------------------------------------------------------------------




def _resolve_play_targets(
    inv: Inventory,
    playbook: PlaybookModel,
    *,
    selector: str | None,
    groups: list[str] | None,
    devices: list[str] | None,
) -> tuple[Device, ...]:
    """Resolve target devices for a playbook run.

    Selection precedence (first match wins):

      1. CLI ``--select``.
      2. CLI ``--group`` and/or ``--device`` (combined; deduplicated).
      3. The playbook's own ``selectors:`` field.
      4. Otherwise: error.

    CLI selection fully overrides playbook defaults; the two are never
    merged. This mirrors how Ansible treats ``-l`` / ``--limit`` and keeps
    the intent unambiguous when scripting.
    """
    if selector and (groups or devices):
        raise typer.BadParameter(
            "use either --select OR --group/--device, not both"
        )

    expr: str | None = None
    if selector:
        expr = selector
    elif groups or devices:
        parts: list[str] = []
        if groups:
            parts.extend(f"g:{g}" for g in groups)
        if devices:
            parts.extend(devices)
        expr = ",".join(parts)
    elif playbook.selectors:
        # Fall back to the playbook's own selectors. We join with ',' so the
        # selector DSL receives every term and unions them, matching how the
        # CLI -g/-d combination behaves.
        expr = ",".join(playbook.selectors)

    if expr is None:
        raise typer.BadParameter(
            "no devices selected: the playbook has no 'selectors:' and no "
            "--device, --group, or --select was given"
        )

    try:
        return select_devices(inv, expr)
    except TerminalhackError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc


def _parse_var_pairs(pairs: list[str] | None) -> dict[str, str]:
    """Parse repeated ``--var KEY=VALUE`` flags into a dict.

    Values are kept verbatim as strings; templates can apply Jinja filters
    like ``| to_int`` if they need typing. We refuse silently-broken
    inputs (missing ``=``, empty key) by raising :class:`typer.BadParameter`
    so the user sees a CLI usage error, not a deep-stack engine failure.
    """
    extras: dict[str, str] = {}
    for raw in pairs or ():
        if "=" not in raw:
            raise typer.BadParameter(
                f"--var must be of the form KEY=VALUE (got: {raw!r})"
            )
        key, _, value = raw.partition("=")
        key = key.strip()
        if not key:
            raise typer.BadParameter(f"--var has empty KEY (got: {raw!r})")
        if key in extras:
            sys.stderr.write(
                f"warning: --var {key}=... given multiple times; using the last value\n"
            )
        extras[key] = value
    return extras


def _split_csv(values: list[str] | None) -> tuple[str, ...]:
    """Flatten a list of repeatable, optionally comma-separated tag flags.

    ``--tags a,b --tags c`` becomes ``("a", "b", "c")``. Empty fragments
    are dropped silently so trailing commas / whitespace don't break the
    selector. Order is preserved (we don't deduplicate; the playbook
    engine treats tag membership as a set anyway).
    """
    out: list[str] = []
    for raw in values or ():
        for part in raw.split(","):
            tag = part.strip()
            if tag:
                out.append(tag)
    return tuple(out)


def _format_play_summary(result: PlaybookRunResult, *, dry_run: bool) -> str:
    """Render the per-device roll-up shown after a playbook run.

    Goes to stderr (like the existing ``run`` summary) so it stays out of
    pipelines that consume the live renderer's stdout.
    """
    header_prefix = "[dry-run] " if dry_run else ""
    lines: list[str] = [
        f"\n{header_prefix}session {result.session_id} done: "
        f"ok={len(result.success_devices)} fail={len(result.failed_devices)} "
        f"skipped_steps={result.total_steps_skipped} "
        f"handlers={result.total_handler_runs} "
        f"duration={result.duration_seconds:.2f}s\n"
    ]
    for outcome in result.outcomes:
        status = "ok " if outcome.success else "FAIL"
        reason = f"  ({outcome.failure_reason})" if outcome.failure_reason else ""
        lines.append(
            f"  {status}  {outcome.device:<24} "
            f"steps_run={outcome.steps_run} "
            f"skipped={outcome.steps_skipped} "
            f"failed={outcome.steps_failed} "
            f"handlers={outcome.handlers_run}"
            f"{reason}\n"
        )
    return "".join(lines)


# ---------------------------------------------------------------------------
# add-ons (``thk mcp``, ``thk board``, ``thk publish`` come from the Pro add-on)
# ---------------------------------------------------------------------------


def _register_plugins() -> None:
    from terminalhack.plugins import load_plugins

    for plugin in load_plugins():
        plugin.register_cli(app)


_register_plugins()


# Last, so ``python -m terminalhack.cli.main`` (used in MCP client configs)
# sees the add-on commands too.
if __name__ == "__main__":
    app()
