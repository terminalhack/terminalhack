"""OS-keyring credential management routes.

The Credentials page is the web counterpart to ``terminalhack creds set``
and ``terminalhack creds delete``: a write-only console that lets an
operator stash, rotate, or clear keyring entries referenced from the
inventory (``DeviceAuth.password_var`` / ``DeviceAuth.enable_password_var``
/ ``JumpHost.password_var``) without ever exposing the stored values to
the browser.

Design constraints
------------------
* **Write-only.** Stored secret *values* are never sent back to the
  client. The page can show whether a given identifier is present in the
  keyring (via :func:`keyring.get_password` returning non-``None``), but
  it never echoes the bytes themselves. That guarantee is what lets us
  ship the page on the same loopback HTTP transport the rest of the GUI
  uses; an operator who can see the page already has shell access to
  the keyring anyway, but we still draw the line so a misconfigured
  reverse proxy can't accidentally stream credentials over the wire.
* **Two surfaces, one route.** The index URL serves both an HTML page
  and a JSON projection (content-negotiated via :func:`wants_json`).
  The mutating endpoints, however, are HTML/HTMX only — the CLI
  already offers a stable scripted interface (``terminalhack creds
  set/delete``), so we don't expose a second contract to maintain.
* **Identifiers, not pickers.** Operators frequently want to manage a
  secret that no inventory device references yet (preparing for a new
  device, rotating a shared secret out-of-band). The form therefore
  takes a free-form identifier rather than a dropdown of inventory
  references. We validate it against the same regex Pydantic uses for
  device names so the rules match what the inventory will accept later.
* **Inventory cross-reference.** When a credential identifier *is*
  referenced from the inventory we surface it on the page so the
  operator sees their stored secrets in the context that needs them.
  Identifiers that are referenced but not yet present in the keyring
  show up as "missing", which is the most useful state to fix.

Why the index/set/delete split lives here
-----------------------------------------
Splitting the keyring access into a tiny, well-tested module keeps the
route handlers focused on HTTP concerns (validation, auth, content
negotiation) while the actual keyring I/O sits in
:mod:`terminalhack.auth.credentials` (which the CLI already uses). The
route module can therefore be unit-tested by patching just the keyring
layer; the CLI tests cover the keyring layer itself.

Response strategy for mutations
-------------------------------
* **Success** issues an ``HX-Redirect`` (HTMX) or a ``303 See Other``
  (plain form) back to ``GET /credentials?msg=…``. The success message
  is encoded in the query string so the redirected page renders a
  green flash without us needing a server-side session store.
* **Failure** (validation or keyring backend error) re-renders the
  index in place with the form prefilled and a red flash banner.
  HTMX submissions ask for ``hx-target="body" hx-swap="outerHTML"`` so
  the swap is functionally identical to a refresh while preserving
  the operator's typed identifier. The status code stays at ``200`` for
  HTML/HTMX (the error message is the signal — the page is fully
  functional) and at ``500`` only for the very rare JSON caller, since
  validation errors on the write endpoints originate from a browser
  form and never from a JSON client in our supported usage.
"""

from __future__ import annotations

import re
from typing import Any

import keyring
from fastapi import APIRouter, Depends, Form, Request, status
from fastapi.responses import JSONResponse, RedirectResponse, Response
from keyring.errors import KeyringError

from terminalhack.auth.credentials import (
    KEYRING_SERVICE,
    delete_secret,
    store_secret,
)
from terminalhack.errors import AuthenticationError
from terminalhack.inventory import Inventory
from terminalhack.web.deps import require_auth
from terminalhack.web.routes._helpers import respond, wants_json
from terminalhack.web.state import AppState

router = APIRouter(tags=["credentials"])


# ---------------------------------------------------------------------------
# Validation
#
# We mirror the inventory's ``_NAME_RE`` exactly: any identifier the GUI
# accepts must also be acceptable as an ``inventory.password_var``, so a
# rotation-now-reference-later workflow can't fail later with a
# Pydantic-shaped error the operator never saw on this page.
# ---------------------------------------------------------------------------

# Same shape as ``terminalhack.inventory.models._NAME_RE``. Duplicated
# here (rather than imported) because the regex is not a public API of
# the inventory module — promoting it would couple two otherwise
# independent areas. The bound and the character set agree by intent;
# the tests assert the equality so a future drift fails loudly.
_IDENTIFIER_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")

#: Defensive cap on the secret value. Picked well above any realistic
#: password (4 KiB) and well below FastAPI's default form-body limit, so
#: a runaway paste from a clipboard manager produces a friendly 400
#: instead of an opaque request-too-large error.
SECRET_VALUE_MAX_LEN = 4096


def _validate_identifier(identifier: str) -> tuple[str, str | None]:
    """Normalise + validate an identifier.

    Returns ``(cleaned_value, error_message_or_None)``. The cleaned
    value is always returned (even on error) so the form can echo
    back what the operator typed for correction.
    """
    cleaned = identifier.strip()
    if not cleaned:
        return cleaned, "identifier is required"
    if not _IDENTIFIER_RE.match(cleaned):
        return cleaned, (
            "invalid identifier: must match "
            f"{_IDENTIFIER_RE.pattern} "
            "(letters, digits, underscore, dot, hyphen; 1-64 chars)"
        )
    return cleaned, None


def _validate_secret_value(value: str) -> tuple[str, str | None]:
    """Reject empty or oversized secret values.

    Trimming is intentionally **not** done here: leading/trailing
    whitespace inside a real password is rare but legitimate, and
    silently stripping it would invalidate auth without the operator
    knowing. We only block the empty case, which mirrors
    :func:`terminalhack.auth.credentials.store_secret`.
    """
    if value == "":
        return value, "refusing to store empty secret"
    if len(value) > SECRET_VALUE_MAX_LEN:
        return value, (
            f"secret value too long ({len(value)} > {SECRET_VALUE_MAX_LEN}); "
            "if your password really is this long, raise SECRET_VALUE_MAX_LEN"
        )
    return value, None


# ---------------------------------------------------------------------------
# Inventory cross-reference
# ---------------------------------------------------------------------------


def _collect_inventory_references(
    inventory: Inventory,
) -> dict[str, list[dict[str, str]]]:
    """Map every keyring identifier in the inventory → who references it.

    Each reference entry carries the *device* name and the *role* the
    secret plays (``password`` / ``enable`` / ``jump_host_password``)
    so the page can surface "this secret is the enable secret for
    edge-rtr-01" rather than a bare device list. Sorted by device name
    for determinism (readable JSON, stable HTML for tests).
    """
    refs: dict[str, list[dict[str, str]]] = {}

    def _record(identifier: str | None, *, device: str, role: str) -> None:
        if not identifier:
            return
        refs.setdefault(identifier, []).append({"device": device, "role": role})

    for device in inventory.devices:
        _record(device.auth.password_var, device=device.name, role="password")
        _record(
            device.auth.enable_password_var,
            device=device.name,
            role="enable",
        )
        if device.jump_host is not None:
            _record(
                device.jump_host.password_var,
                device=device.name,
                role="jump_host_password",
            )

    for entries in refs.values():
        entries.sort(key=lambda e: (e["device"], e["role"]))

    return refs


def _identifier_in_keyring(identifier: str) -> bool | None:
    """Probe whether ``identifier`` exists in the OS keyring.

    Returns ``True`` / ``False`` for present / absent, and ``None`` when
    the keyring backend itself failed (no Keychain access, headless
    Linux without Secret Service, etc.). The tri-state lets the page
    distinguish "definitely missing — go set it" from "we couldn't
    even ask — fix your environment first".

    We use :func:`keyring.get_password` rather than a dedicated probe
    API because the keyring library does not expose one; the get is
    cheap on every supported backend and we never look at the returned
    value (so the secret never reaches Python beyond the local frame).
    """
    try:
        value = keyring.get_password(KEYRING_SERVICE, identifier)
    except KeyringError:
        return None
    # Drop the reference to the value as soon as possible. We never
    # compare it, never log it, and never return it; the comparison
    # happens against the sentinel ``None`` only.
    return value is not None


# ---------------------------------------------------------------------------
# Page model
# ---------------------------------------------------------------------------


def _status_label(present: bool | None) -> str:
    """Map the tri-state probe into the strings used by the template."""
    if present is True:
        return "present"
    if present is False:
        return "missing"
    return "unknown"


def _build_entries(state: AppState) -> list[dict[str, Any]]:
    """Project a stable list of credential entries for the index page.

    Entries are limited to identifiers referenced from the inventory.
    The page also accepts free-form identifiers via the form, so an
    operator can stash a secret for a future device, but we deliberately
    do *not* enumerate orphan keyring entries here:

    * The keyring library exposes :func:`get_credential` but no stable
      listing primitive across backends, so the orphan list would be
      backend-dependent and confusingly partial.
    * Each enumeration would also probe every identifier, multiplying
      keyring round-trips on a page load.
    * The CLI's ``creds delete`` is the supported orphan-removal path;
      operators who know an orphan exists can also type its name into
      the form and re-delete idempotently.

    Each entry carries:

    * ``identifier``: the keyring key.
    * ``status``: ``"present"`` | ``"missing"`` | ``"unknown"`` —
      reflects the tri-state from :func:`_identifier_in_keyring`.
    * ``references``: list of ``{device, role}`` dicts describing
      every inventory consumer of this identifier (always non-empty,
      since the entry list is built from those references).
    """
    refs = _collect_inventory_references(state.inventory)
    entries: list[dict[str, Any]] = []
    for identifier in sorted(refs):
        present = _identifier_in_keyring(identifier)
        entries.append(
            {
                "identifier": identifier,
                "status": _status_label(present),
                "references": refs[identifier],
            }
        )
    return entries


def _summary(entries: list[dict[str, Any]]) -> dict[str, int]:
    """Compute the dashboard counters surfaced at the top of the page."""
    counts: dict[str, int] = {"present": 0, "missing": 0, "unknown": 0}
    for entry in entries:
        counts[entry["status"]] = counts.get(entry["status"], 0) + 1
    counts["total"] = len(entries)
    return counts


def _backend_status() -> dict[str, str | None]:
    """Surface which keyring backend is in use (best-effort).

    Used purely for diagnostics in the page footer. The keyring library
    occasionally raises when the backend is unavailable (e.g. headless
    Linux with no Secret Service), so we swallow the error and surface
    it as a friendly string instead of letting the page 500 on render.
    """
    try:
        backend = keyring.get_keyring()
    except KeyringError as exc:
        return {"backend": None, "error": str(exc)}
    return {"backend": type(backend).__name__, "error": None}


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get("/credentials", response_class=Response)
async def credentials_index(
    request: Request,
    state: AppState = Depends(require_auth),
) -> Response:
    """Render the credentials console.

    HTML callers see the full page (form + entry list + summary).
    JSON callers receive the same projection sans flash messaging,
    suitable for ``curl`` health-check style tooling that wants to
    answer "is identifier X populated yet?" without the form chrome.

    A ``?msg=…`` query parameter from a successful redirect is picked
    up here as a green flash banner; operators who hand-craft the URL
    can therefore deep-link a status message ("just rotated X").
    """
    return _render_index(request, state)


@router.post("/credentials/set")
async def credentials_set(
    request: Request,
    # ``Form("")`` (default empty) instead of ``Form(...)`` so the
    # framework lets empty submissions through to our validator, which
    # responds with a friendly in-page flash banner ("identifier is
    # required") rather than a bare 422 JSON error. The form fields
    # themselves are still marked ``required`` in the HTML, so a
    # JS-enabled browser blocks the submit before it even reaches us;
    # this branch matters when an operator (or curl) bypasses that
    # client-side guard.
    identifier: str = Form(""),
    value: str = Form(""),
    state: AppState = Depends(require_auth),
) -> Response:
    """Store ``value`` under ``identifier`` in the OS keyring."""
    cleaned_id, err = _validate_identifier(identifier)
    if err is not None:
        return _error_response(request, state, cleaned_id, err, json_status=400)

    cleaned_value, err = _validate_secret_value(value)
    if err is not None:
        return _error_response(request, state, cleaned_id, err, json_status=400)

    try:
        store_secret(cleaned_id, cleaned_value)
    except AuthenticationError as exc:
        return _error_response(
            request,
            state,
            cleaned_id,
            str(exc),
            json_status=500,
        )
    finally:
        # Drop the in-memory reference to the cleartext as soon as the
        # keyring call returns (success or failure). The form-bound
        # local ``value`` and ``cleaned_value`` go out of scope at
        # function return anyway; this is a belt-and-braces rebind so
        # an exception traceback frame retained by a debugger doesn't
        # carry the secret along.
        cleaned_value = ""

    return _success_redirect(
        request,
        flash_message=f"Stored secret for '{cleaned_id}'.",
    )


@router.post("/credentials/delete")
async def credentials_delete(
    request: Request,
    # ``Form("")`` for the same UX reason as ``credentials_set``: empty
    # submissions get our in-page validator's friendly error rather
    # than the framework's bare 422.
    identifier: str = Form(""),
    state: AppState = Depends(require_auth),
) -> Response:
    """Remove ``identifier`` from the OS keyring (idempotent).

    Deleting a missing identifier is treated as a soft success: the
    operator's intent ("ensure this is gone") is honoured without
    forcing them to refresh first.
    """
    cleaned_id, err = _validate_identifier(identifier)
    if err is not None:
        return _error_response(request, state, cleaned_id, err, json_status=400)

    try:
        existed = delete_secret(cleaned_id)
    except AuthenticationError as exc:
        return _error_response(
            request,
            state,
            cleaned_id,
            str(exc),
            json_status=500,
        )

    return _success_redirect(
        request,
        flash_message=(
            f"Deleted secret for '{cleaned_id}'."
            if existed
            else f"No secret stored for '{cleaned_id}'; nothing to delete."
        ),
    )


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------


def _is_htmx(request: Request) -> bool:
    """Return whether the request was issued by HTMX."""
    return request.headers.get("hx-request", "").lower() == "true"


def _render_index(
    request: Request,
    state: AppState,
    *,
    form: dict[str, str] | None = None,
    flash: dict[str, str] | None = None,
    status_code: int = 200,
) -> Response:
    """Build the credentials index page (and its JSON projection)."""
    entries = _build_entries(state)
    summary = _summary(entries)
    backend = _backend_status()

    # If no explicit flash was supplied (e.g. by an error path), pick
    # one up from a success-redirect's ``?msg=…``. We trim and length-
    # cap the message so a hand-crafted URL can't inject arbitrarily
    # long content into the page.
    if flash is None:
        msg = (request.query_params.get("msg") or "").strip()
        if msg:
            flash = {"level": "ok", "message": msg[:512]}

    json_payload: dict[str, Any] = {
        "summary": summary,
        "entries": entries,
        "backend": backend,
    }

    return respond(
        request,
        template="credentials.html",
        nav="credentials",
        title="Credentials",
        html_context={
            "entries": entries,
            "summary": summary,
            "backend": backend,
            "form": form or {"identifier": "", "value": ""},
            "flash": flash,
        },
        json_payload=json_payload,
        status_code=status_code,
    )


def _success_redirect(request: Request, *, flash_message: str) -> Response:
    """Issue a redirect to ``/credentials`` after a successful mutation.

    The flash message is delivered via a query parameter so the
    re-rendered page can pick it up on the next ``GET``. We URL-encode
    via :class:`RedirectResponse` (Starlette handles the encoding) so
    operator-supplied identifiers can't break the URL even if they
    contain characters the regex wouldn't permit (defence in depth).
    """
    target = f"/credentials?msg={flash_message}"
    if _is_htmx(request):
        # ``HX-Redirect`` tells HTMX to swap the *whole* page rather
        # than the response body — this is the cleanest way to refresh
        # the entries table, summary counters, and form together. We
        # still return a 200 + empty body because HTMX never reads them
        # when the redirect header is present.
        return Response(
            status_code=status.HTTP_200_OK,
            headers={"HX-Redirect": target},
        )
    return RedirectResponse(
        target,
        status_code=status.HTTP_303_SEE_OTHER,
    )


def _error_response(
    request: Request,
    state: AppState,
    identifier: str,
    detail: str,
    *,
    json_status: int,
) -> Response:
    """Render the post-mutation failure path.

    HTML and HTMX callers receive an in-page re-render with the
    identifier prefilled and a red flash banner — status ``200`` so the
    HTMX swap fires without needing custom error-handling config (HTMX
    1.x ignores 4xx/5xx by default). JSON callers get the supplied
    ``json_status`` so a curl probe still distinguishes a validation
    error (``400``) from a keyring backend failure (``500``).
    """
    if wants_json(request):
        return JSONResponse(
            {"error": detail, "identifier": identifier},
            status_code=json_status,
        )

    flash = {"level": "err", "message": detail}
    # Echo the identifier the operator typed; we never echo the secret
    # value so a credential never round-trips through the browser DOM.
    form = {"identifier": identifier, "value": ""}
    return _render_index(
        request,
        state,
        form=form,
        flash=flash,
        status_code=status.HTTP_200_OK,
    )


# Re-export the validation regex bound for tests so a future drift
# from the inventory regex fails loudly at the seam where it matters.
__all__ = [
    "SECRET_VALUE_MAX_LEN",
    "_IDENTIFIER_RE",
    "router",
]
