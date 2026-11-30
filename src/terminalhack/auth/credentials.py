"""Credential resolution for SSH connections.

Design principles
-----------------

* **No plaintext secrets in the inventory.** The inventory only references
  *credential identifiers* (e.g. ``password_var: PROD_ROUTER_PWD``). The
  actual secret is stored in the OS keyring (Keychain on macOS, Secret
  Service on Linux, Credential Manager on Windows) or read from environment
  variables (env vars are only acceptable for CI; users see a warning).
* **Strict precedence.** Each :class:`ResolvedCredential` is built from a
  deterministic walk so failures are predictable:

  1. SSH agent (if ``use_agent=True`` and an agent is available).
  2. Private key file (``key_path``, with optional passphrase).
  3. OS keyring password (``password_var``).
  4. Environment variable (``${PASSWORD_VAR}``) - emits warning.
  5. Interactive prompt (only when ``allow_prompt=True`` and the process is
     attached to a TTY).

* **Defence in depth.** Resolved secrets are wrapped in :class:`Secret`,
  which redacts itself in ``repr``/``str`` and supports
  :meth:`zeroize` to overwrite the underlying ``bytearray`` after use.
  Callers SHOULD call ``zeroize()`` from a ``finally`` block.

* **Never log secrets.** This module never emits the secret value through
  any logger. The structured logging layer also has a final-line redactor
  in :mod:`terminalhack.utils.logging`.
"""

from __future__ import annotations

import getpass
import os
import sys
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import keyring
from keyring.errors import KeyringError

from terminalhack.errors import AuthenticationError
from terminalhack.inventory.models import Device, DeviceAuth
from terminalhack.utils.logging import get_logger

_log = get_logger(__name__)

KEYRING_SERVICE: Final[str] = "terminalhack"


class Secret:
    """Wrapper around bytes that redacts itself on repr/str.

    Callers retrieve the raw bytes via :meth:`reveal`. After use, callers
    SHOULD call :meth:`zeroize` to scrub the buffer in memory. This is best
    effort - Python strings are immutable and may be copied around by the
    interpreter, but at least the most direct copy is wiped.
    """

    __slots__ = ("_buf", "_zeroed")

    def __init__(self, value: str | bytes) -> None:
        if isinstance(value, str):
            value = value.encode("utf-8")
        self._buf = bytearray(value)
        self._zeroed = False

    def reveal(self) -> bytes:
        if self._zeroed:
            raise AuthenticationError("attempted to read zeroized Secret")
        return bytes(self._buf)

    def reveal_str(self) -> str:
        return self.reveal().decode("utf-8")

    def zeroize(self) -> None:
        for i in range(len(self._buf)):
            self._buf[i] = 0
        self._zeroed = True

    def __repr__(self) -> str:
        return "Secret(***)"

    def __str__(self) -> str:
        return "***"

    def __del__(self) -> None:
        # Best-effort scrubbing on garbage collection.
        if not self._zeroed:
            with suppress(Exception):
                self.zeroize()


@dataclass(slots=True)
class ResolvedCredential:
    """The fully resolved set of authentication material for one device.

    All fields are optional individually, but at least one usable
    authentication method must be present (validated by
    :meth:`__post_init__`).
    """

    username: str
    use_agent: bool = False
    private_key_path: Path | None = None
    private_key_passphrase: Secret | None = None
    password: Secret | None = None
    enable_password: Secret | None = None
    methods_attempted: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not self.username:
            raise AuthenticationError("resolved credential is missing a username")
        if not (self.use_agent or self.private_key_path or self.password):
            raise AuthenticationError(
                f"no authentication method available for user {self.username!r}: "
                "configure key_path, password_var, or enable SSH agent"
            )

    def zeroize(self) -> None:
        """Wipe all secret material owned by this credential."""
        if self.password is not None:
            self.password.zeroize()
        if self.private_key_passphrase is not None:
            self.private_key_passphrase.zeroize()
        if self.enable_password is not None:
            self.enable_password.zeroize()


class CredentialResolver:
    """Resolves credentials for devices using the configured precedence."""

    def __init__(
        self,
        *,
        allow_prompt: bool = True,
        allow_env_fallback: bool = True,
        env_warning_emitted: bool = False,
    ) -> None:
        self._allow_prompt = allow_prompt
        self._allow_env_fallback = allow_env_fallback
        # Cache prompted secrets within a single CLI invocation so the user
        # is not asked the same password multiple times.
        self._prompt_cache: dict[str, Secret] = {}
        self._env_warning_emitted = env_warning_emitted

    # Public ------------------------------------------------------------------

    def resolve(self, device: Device, *, default_username: str | None = None) -> ResolvedCredential:
        """Build a :class:`ResolvedCredential` for the device."""
        username = device.username or default_username
        if not username:
            raise AuthenticationError(
                f"device {device.name!r} has no username configured "
                "(set device.username or defaults.username)"
            )

        auth: DeviceAuth = device.auth
        attempted: list[str] = []

        key_path: Path | None = None
        if auth.key_path:
            key_path = Path(auth.key_path).expanduser()
            if not key_path.is_file():
                raise AuthenticationError(
                    f"private key for device {device.name!r} not found: {key_path}"
                )
            self._check_key_permissions(key_path)
            attempted.append(f"key:{key_path}")

        # Use SSH agent if requested. AsyncSSH itself will silently skip when
        # no agent socket is reachable - we only record intent here.
        use_agent = auth.use_agent and bool(os.environ.get("SSH_AUTH_SOCK"))
        if auth.use_agent and not os.environ.get("SSH_AUTH_SOCK"):
            _log.debug("ssh_agent_unavailable", device=device.name)
        if use_agent:
            attempted.append("agent")

        password: Secret | None = None
        if auth.password is not None:
            password = Secret(auth.password)
            attempted.append("password_direct")
        elif auth.password_var:
            password = self._lookup_secret(
                auth.password_var, purpose=f"device {device.name!r} password"
            )
            attempted.append(f"password_var:{auth.password_var}")

        # Optional Cisco enable secret.
        enable_password: Secret | None = None
        if auth.enable_password_var:
            enable_password = self._lookup_secret(
                auth.enable_password_var,
                purpose=f"device {device.name!r} enable password",
            )

        # If still nothing usable and prompting is allowed, ask the user once.
        if password is None and not use_agent and key_path is None:
            if not self._allow_prompt:
                raise AuthenticationError(
                    f"no credential available for device {device.name!r} "
                    "and interactive prompting is disabled"
                )
            password = self._prompt_password(device.name, username)
            attempted.append("prompt")

        return ResolvedCredential(
            username=username,
            use_agent=use_agent,
            private_key_path=key_path,
            password=password,
            enable_password=enable_password,
            methods_attempted=tuple(attempted),
        )

    # Internal ---------------------------------------------------------------

    def _lookup_secret(self, identifier: str, *, purpose: str) -> Secret:
        """Look up ``identifier`` in OS keyring, then env var as fallback."""
        # 1) OS keyring (preferred).
        try:
            value = keyring.get_password(KEYRING_SERVICE, identifier)
        except KeyringError as exc:
            _log.warning("keyring_unavailable", identifier=identifier, error=str(exc))
            value = None

        if value is not None:
            return Secret(value)

        # 2) Environment variable (CI fallback).
        if self._allow_env_fallback:
            env_value = os.environ.get(identifier)
            if env_value is not None:
                if not self._env_warning_emitted:
                    _log.warning(
                        "credential_from_env",
                        message=(
                            "Reading secret from environment variable. Prefer "
                            "the OS keyring (`terminalhack creds set`) outside CI."
                        ),
                        identifier=identifier,
                    )
                    self._env_warning_emitted = True
                return Secret(env_value)

        # 3) Prompt as last resort.
        if not self._allow_prompt:
            raise AuthenticationError(
                f"secret {identifier!r} not found in keyring or environment "
                f"(needed for {purpose}); prompting disabled"
            )

        cache_key = f"id:{identifier}"
        if cache_key in self._prompt_cache:
            return self._prompt_cache[cache_key]

        if not _is_tty():
            raise AuthenticationError(
                f"secret {identifier!r} not found and no TTY available for prompting"
            )

        secret = Secret(getpass.getpass(prompt=f"Enter secret for {identifier} ({purpose}): "))
        self._prompt_cache[cache_key] = secret
        return secret

    def _prompt_password(self, device_name: str, username: str) -> Secret:
        cache_key = f"dev:{device_name}:{username}"
        if cache_key in self._prompt_cache:
            return self._prompt_cache[cache_key]
        if not _is_tty():
            raise AuthenticationError(
                f"no credential for device {device_name!r} and no TTY for prompting"
            )
        secret = Secret(
            getpass.getpass(prompt=f"Password for {username}@{device_name}: ")
        )
        self._prompt_cache[cache_key] = secret
        return secret

    @staticmethod
    def _check_key_permissions(path: Path) -> None:
        """Refuse world-readable keys on POSIX systems (matches OpenSSH behaviour)."""
        try:
            mode = path.stat().st_mode & 0o777
        except OSError as exc:
            raise AuthenticationError(f"cannot stat key {path}: {exc}") from exc
        if sys.platform.startswith(("linux", "darwin")) and mode & 0o077:
            raise AuthenticationError(
                f"private key {path} has insecure permissions {oct(mode)}; "
                "expected 0600 or stricter"
            )


def _is_tty() -> bool:
    try:
        return sys.stdin.isatty() and sys.stderr.isatty()
    except (AttributeError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Helpers for the `creds` CLI subcommand.
# ---------------------------------------------------------------------------


def store_secret(identifier: str, value: str) -> None:
    """Persist a secret in the OS keyring."""
    if not identifier:
        raise AuthenticationError("identifier must not be empty")
    if value == "":
        raise AuthenticationError("refusing to store empty secret")
    try:
        keyring.set_password(KEYRING_SERVICE, identifier, value)
    except KeyringError as exc:
        raise AuthenticationError(f"keyring write failed for {identifier!r}: {exc}") from exc


def delete_secret(identifier: str) -> bool:
    """Delete a secret from the keyring. Returns True if it existed."""
    try:
        existed = keyring.get_password(KEYRING_SERVICE, identifier) is not None
        if existed:
            keyring.delete_password(KEYRING_SERVICE, identifier)
        return existed
    except KeyringError as exc:
        raise AuthenticationError(f"keyring delete failed for {identifier!r}: {exc}") from exc
