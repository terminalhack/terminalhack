"""Authentication subsystem: credential resolution + secret handling."""

from __future__ import annotations

from terminalhack.auth.credentials import (
    KEYRING_SERVICE,
    CredentialResolver,
    ResolvedCredential,
    Secret,
    delete_secret,
    store_secret,
)

__all__ = [
    "KEYRING_SERVICE",
    "CredentialResolver",
    "ResolvedCredential",
    "Secret",
    "delete_secret",
    "store_secret",
]
