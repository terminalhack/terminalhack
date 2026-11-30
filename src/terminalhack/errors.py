"""Application-wide exception hierarchy.

All exceptions raised intentionally by terminalhack inherit from
:class:`TerminalhackError` so callers can catch the whole family with one
``except`` clause without swallowing unrelated errors.
"""

from __future__ import annotations


class TerminalhackError(Exception):
    """Base class for all terminalhack-specific exceptions."""


class InventoryError(TerminalhackError):
    """Raised when an inventory file is missing, malformed, or semantically invalid."""


class AuthenticationError(TerminalhackError):
    """Raised when credential resolution or SSH authentication fails."""


class ConnectionError(TerminalhackError):
    """Raised when an SSH connection cannot be established or is lost."""


class ExecutionError(TerminalhackError):
    """Raised when a remote command execution fails irrecoverably."""


class GuardrailError(TerminalhackError):
    """Raised when a guardrail definition or extension file is malformed.

    Distinct from :class:`GuardrailViolation`: this is a *configuration*
    failure (bad regex, duplicate name, malformed YAML) raised at load
    time, while :class:`GuardrailViolation` is a *runtime* signal raised
    when a command actually matches a rule and policy refuses to run it.
    """


class GuardrailViolation(TerminalhackError):
    """Raised when a command matches a configured dangerous-command pattern.

    Carries the matched pattern and severity so callers can choose to prompt,
    abort, or log according to policy.
    """

    def __init__(self, command: str, pattern: str, severity: str, message: str) -> None:
        super().__init__(message)
        self.command = command
        self.pattern = pattern
        self.severity = severity


class PlaybookError(TerminalhackError):
    """Raised when a playbook is malformed or a step fails fatally."""


class StorageError(TerminalhackError):
    """Raised when log storage operations fail."""


class PublishError(TerminalhackError):
    """Raised when publishing work records to a Git hosting service fails."""
