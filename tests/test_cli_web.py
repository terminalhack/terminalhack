"""Tests for the ``terminalhack web`` CLI subcommand.

Focus is on the *decisions* the command makes before it actually hands
control to uvicorn:

* Loopback detection (``_is_loopback_bind``) — security-critical predicate
  that gates the no-auth shortcut.
* Argument validation: refusing ``--no-auth`` on non-loopback binds.
* Token-derivation policy:
    - loopback + no flag      → no token
    - loopback + ``--token X`` → ``"X"`` (operator opt-in)
    - off-loopback (no token)  → auto-generated token
    - off-loopback + ``--no-auth`` → exit 2

We patch :func:`uvicorn.run` so the tests stay hermetic (no socket bind,
no event loop) and we only inspect the :class:`AppState` constructed by
the CLI just before the server would start.

Why a separate test file: keeping web/CLI tests next to the smoke tests
in ``test_web_smoke.py`` would mix two concerns — that file is about HTTP
behaviour, this one is about command-line argument plumbing — and a
focused module makes failures obvious from the test name alone.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from terminalhack.cli.main import _is_loopback_bind, app
from terminalhack.web.state import AppState

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_minimal_inventory(tmp_path: Path) -> Path:
    """Write a one-device inventory YAML and return its path.

    The CLI command warns (but does not fail) on an empty inventory; we
    include a single device so the happy-path tests don't have to filter
    that diagnostic out of stderr. The schema requires devices to live
    inside ``groups.<name>.devices`` — top-level ``devices`` is rejected
    by :mod:`terminalhack.inventory.loader`, so we mirror the canonical
    layout from ``examples/inventory.yaml``.
    """
    inv = {
        "defaults": {"username": "admin", "device_type": "linux"},
        "groups": {
            "smoke": {
                "devices": [
                    {
                        "name": "rtr1",
                        "host": "10.0.0.1",
                    }
                ]
            }
        },
    }
    path = tmp_path / "inventory.yml"
    path.write_text(yaml.safe_dump(inv), encoding="utf-8")
    return path


@pytest.fixture
def captured_state(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Patch ``uvicorn.run`` and capture the constructed :class:`AppState`.

    The web command imports ``uvicorn`` and ``create_app`` lazily inside
    the function body, so we patch them at the import site (the
    ``terminalhack.cli.main`` module namespace would not work — they are
    not bound there).

    The fixture also replaces :func:`terminalhack.web.app.create_app` with
    a no-op so we never construct a real FastAPI app: it would otherwise
    insist on writeable session/index dirs and trigger keyring access on
    some platforms during the smoke run.
    """
    captured: dict[str, Any] = {}

    def fake_create_app(state: AppState) -> object:
        captured["state"] = state
        # Returned value just needs to be truthy and accepted by the
        # patched ``uvicorn.run``; a sentinel object is safer than a
        # ``MagicMock`` because it cannot accidentally absorb attribute
        # access from later refactors.
        return object()

    def fake_uvicorn_run(*args: Any, **kwargs: Any) -> None:
        captured["uvicorn_args"] = args
        captured["uvicorn_kwargs"] = kwargs

    # Patch where the command resolves them at runtime — module-level
    # imports for ``uvicorn``/``create_app`` happen *inside* the
    # ``web()`` function, so we have to patch the source modules.
    import uvicorn

    import terminalhack.web.app as web_app_module

    monkeypatch.setattr(uvicorn, "run", fake_uvicorn_run)
    monkeypatch.setattr(web_app_module, "create_app", fake_create_app)

    return captured


# ---------------------------------------------------------------------------
# Pure predicate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host, expected",
    [
        ("127.0.0.1", True),
        ("::1", True),
        ("localhost", True),
        # Case-insensitive + tolerant of accidental whitespace.
        ("LOCALHOST", True),
        ("  127.0.0.1 ", True),
        # Anything else — even loopback-ish names that *might* resolve to
        # 127.0.0.1 — must not get the no-auth shortcut. We do not want
        # name resolution influencing security decisions.
        ("0.0.0.0", False),
        ("::", False),
        ("192.168.1.10", False),
        ("ip6-loopback", False),
        ("127.0.0.2", False),  # 127/8 ≠ literal 127.0.0.1 by design.
    ],
)
def test_is_loopback_bind(host: str, expected: bool) -> None:
    assert _is_loopback_bind(host) is expected


# ---------------------------------------------------------------------------
# CLI integration: token-derivation policy
# ---------------------------------------------------------------------------


def test_web_loopback_default_disables_auth(
    tmp_path: Path,
    captured_state: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default invocation = 127.0.0.1 = no token, no login wall."""
    monkeypatch.setenv("TERMINALHACK_DATA_DIR", str(tmp_path / "data"))
    inv = _write_minimal_inventory(tmp_path)

    runner = CliRunner()
    result = runner.invoke(app, ["web", "-i", str(inv)])

    assert result.exit_code == 0, result.output
    state: AppState = captured_state["state"]
    assert state.token is None
    assert state.auth_required is False
    # Diagnostics surface the choice to the operator — we assert on the
    # message rather than the absence of a token line because the latter
    # is easy to break with cosmetic output changes.
    assert "authentication: disabled" in result.output


def test_web_loopback_honours_explicit_token(
    tmp_path: Path,
    captured_state: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Loopback + ``--token`` opts in to auth (e.g. for a shared session)."""
    monkeypatch.setenv("TERMINALHACK_DATA_DIR", str(tmp_path / "data"))
    inv = _write_minimal_inventory(tmp_path)

    runner = CliRunner()
    result = runner.invoke(
        app,
        ["web", "-i", str(inv), "--token", "shared-secret-xyz"],
    )

    assert result.exit_code == 0, result.output
    state: AppState = captured_state["state"]
    assert state.token == "shared-secret-xyz"
    assert state.auth_required is True
    assert "auth token: shared-secret-xyz" in result.output


def test_web_off_loopback_auto_generates_token(
    tmp_path: Path,
    captured_state: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Binding to 0.0.0.0 must mint a token even when none was supplied."""
    monkeypatch.setenv("TERMINALHACK_DATA_DIR", str(tmp_path / "data"))
    inv = _write_minimal_inventory(tmp_path)

    runner = CliRunner()
    result = runner.invoke(app, ["web", "-i", str(inv), "--host", "0.0.0.0"])

    assert result.exit_code == 0, result.output
    state: AppState = captured_state["state"]
    assert state.token is not None
    # ``secrets.token_urlsafe(32)`` yields ~43 url-safe characters;
    # checking ``>= 30`` is robust against the exact length while still
    # rejecting anything short enough to be a placeholder mistake.
    assert len(state.token) >= 30
    assert state.auth_required is True
    # The login URL line in the printout uses the bound host; we assert
    # on the bind diagnostics so a regression that prints "127.0.0.1"
    # despite a non-loopback bind would fail loudly.
    assert "0.0.0.0:8765" in result.output


def test_web_off_loopback_uses_supplied_token(
    tmp_path: Path,
    captured_state: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Off-loopback + ``--token`` skips token generation."""
    monkeypatch.setenv("TERMINALHACK_DATA_DIR", str(tmp_path / "data"))
    inv = _write_minimal_inventory(tmp_path)

    runner = CliRunner()
    result = runner.invoke(
        app,
        ["web", "-i", str(inv), "--host", "0.0.0.0", "--token", "fixed"],
    )

    assert result.exit_code == 0, result.output
    state: AppState = captured_state["state"]
    assert state.token == "fixed"


def test_web_no_auth_off_loopback_is_rejected(
    tmp_path: Path,
    captured_state: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``--no-auth`` is only safe on loopback; off-loopback exits 2."""
    monkeypatch.setenv("TERMINALHACK_DATA_DIR", str(tmp_path / "data"))
    inv = _write_minimal_inventory(tmp_path)

    runner = CliRunner()
    result = runner.invoke(
        app,
        ["web", "-i", str(inv), "--host", "0.0.0.0", "--no-auth"],
    )

    assert result.exit_code == 2
    # We never even reached the AppState construction.
    assert "state" not in captured_state
    # Operator-facing message must be in stderr, but Typer's CliRunner
    # merges streams by default — checking ``result.output`` is fine.
    assert "refusing --no-auth" in result.output


def test_web_no_auth_on_loopback_is_allowed(
    tmp_path: Path,
    captured_state: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``--no-auth`` on loopback is a no-op (already the default)."""
    monkeypatch.setenv("TERMINALHACK_DATA_DIR", str(tmp_path / "data"))
    inv = _write_minimal_inventory(tmp_path)

    runner = CliRunner()
    result = runner.invoke(app, ["web", "-i", str(inv), "--no-auth"])

    assert result.exit_code == 0, result.output
    state: AppState = captured_state["state"]
    assert state.token is None


def test_web_inherits_inventory_path_into_state(
    tmp_path: Path,
    captured_state: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The CLI must surface the *resolved* inventory path in AppState.

    Operators rely on the GUI footer to know which file is loaded; if
    the CLI passed a relative path here, restarting the server from a
    different working directory would silently change which inventory
    the UI claims to be reading.
    """
    monkeypatch.setenv("TERMINALHACK_DATA_DIR", str(tmp_path / "data"))
    inv = _write_minimal_inventory(tmp_path)

    runner = CliRunner()
    result = runner.invoke(app, ["web", "-i", str(inv)])

    assert result.exit_code == 0, result.output
    state: AppState = captured_state["state"]
    # ``Path.resolve()`` is idempotent — the assertion is essentially:
    # "the CLI did call resolve() before storing the path".
    assert state.inventory_path == inv.resolve()


def test_web_passes_host_and_port_to_uvicorn(
    tmp_path: Path,
    captured_state: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """uvicorn.run receives the same host/port we put into AppState."""
    monkeypatch.setenv("TERMINALHACK_DATA_DIR", str(tmp_path / "data"))
    inv = _write_minimal_inventory(tmp_path)

    runner = CliRunner()
    result = runner.invoke(
        app,
        ["web", "-i", str(inv), "--host", "127.0.0.1", "--port", "9999"],
    )

    assert result.exit_code == 0, result.output
    kwargs = captured_state["uvicorn_kwargs"]
    assert kwargs["host"] == "127.0.0.1"
    assert kwargs["port"] == 9999
    state: AppState = captured_state["state"]
    assert state.bind_host == "127.0.0.1"
    assert state.bind_port == 9999


def test_web_without_inventory_flag_auto_creates_default(
    tmp_path: Path,
    captured_state: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Running ``terminalhack web`` with no ``-i`` initializes inventory.local.yaml."""
    monkeypatch.setenv("TERMINALHACK_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.chdir(tmp_path)

    runner = CliRunner()
    result = runner.invoke(app, ["web"])

    assert result.exit_code == 0, result.output
    default_inv = tmp_path / "inventory.local.yaml"
    assert default_inv.is_file()
    state: AppState = captured_state["state"]
    assert state.inventory_path == default_inv.resolve()
    assert "created starter inventory" in result.output

