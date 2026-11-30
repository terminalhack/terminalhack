"""Token-based authentication for the web GUI.

We support two operational modes, picked at server start:

1. **Loopback, no auth.** The default when binding to ``127.0.0.1``.
   Anyone with shell access on the workstation can already run
   ``terminalhack`` directly, so requiring an HTTP token would add friction
   without raising the security bar.
2. **Token-required.** Mandatory whenever the bind host is not a loopback
   address. The token is produced once at startup (auto-generated if the
   operator did not supply one) and accepted in two equivalent forms:

   * ``Authorization: Bearer <token>`` header — for ``curl`` / scripted
     access and HTMX requests we configure with the header.
   * ``terminalhack_token=<token>`` cookie — for browser navigation, set
     once via the ``/auth/login?token=…`` landing page.

Comparison is done with :func:`hmac.compare_digest` so a misaligned token
doesn't leak length-difference timings. Failures return ``401`` for missing
credentials and ``403`` for present-but-wrong ones, matching the standard
HTTP semantics.
"""

from __future__ import annotations

import hmac
import secrets

from fastapi import HTTPException, Request, WebSocket, status

from terminalhack.web.state import AppState

#: Cookie name used to persist the bearer token across browser navigations.
TOKEN_COOKIE = "terminalhack_token"
#: Header name accepted for the bearer token, in addition to ``Authorization: Bearer``.
TOKEN_HEADER = "X-Terminalhack-Token"


def generate_token() -> str:
    """Produce a fresh URL-safe token for the no-explicit-token case.

    256 bits of entropy is overkill for an LAN-bound web GUI but the cost
    is zero and it keeps us well clear of brute-force territory.
    """
    return secrets.token_urlsafe(32)


def extract_token(request: Request) -> str | None:
    """Pull the candidate token from any of the supported transports.

    Header takes precedence over cookie so an operator can override a
    stale cookie by passing ``-H 'Authorization: Bearer …'`` from curl.
    """
    auth = request.headers.get("authorization")
    if auth and auth.lower().startswith("bearer "):
        return auth[7:].strip() or None
    custom = request.headers.get(TOKEN_HEADER)
    if custom:
        return custom.strip() or None
    cookie = request.cookies.get(TOKEN_COOKIE)
    if cookie:
        return cookie or None
    return None


def verify_request(request: Request, state: AppState) -> None:
    """Enforce the configured auth policy on ``request``.

    Parameters
    ----------
    request
        The incoming request; queried for headers and cookies.
    state
        The shared :class:`AppState`; ``state.token`` is the canonical
        secret to compare against.

    Raises
    ------
    HTTPException
        ``401 Unauthorized`` when no credential is supplied at all (so
        clients can prompt for one), ``403 Forbidden`` when a credential
        is supplied but does not match.
    """
    if state.token is None:
        # Auth disabled (loopback mode): every request is allowed through.
        return

    presented = extract_token(request)
    if presented is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing token",
            headers={"WWW-Authenticate": 'Bearer realm="terminalhack"'},
        )
    # Constant-time compare on byte buffers of equal length. ``compare_digest``
    # already handles unequal lengths in constant time relative to the longer
    # input, so we don't need to pre-check len().
    if not hmac.compare_digest(presented.encode("utf-8"), state.token.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="invalid token",
        )


def _extract_ws_token(websocket: WebSocket) -> str | None:
    """Pull the candidate token from any of the WebSocket-friendly transports.

    Browsers automatically attach cookies set by the login page, so the
    common case (operator opened the live page from a normal click)
    just works. We additionally accept the bearer header and a
    ``?token=...`` query parameter so:

    * scripted clients (``websocat -H``) can avoid touching cookie
      stores;
    * environments where setting the cookie is awkward (cross-origin
      Jupyter notebook, embedded preview pane) can fall back to a
      query string.

    Lookup order matches :func:`extract_token`'s precedence
    (``Authorization`` > custom header > cookie) and then appends the
    query-string fallback last so a stale cookie still wins over an
    accidentally bookmarked URL containing the token.
    """
    auth = websocket.headers.get("authorization")
    if auth and auth.lower().startswith("bearer "):
        return auth[7:].strip() or None
    custom = websocket.headers.get(TOKEN_HEADER)
    if custom:
        return custom.strip() or None
    cookie = websocket.cookies.get(TOKEN_COOKIE)
    if cookie:
        return cookie or None
    query_token = websocket.query_params.get("token")
    if query_token:
        return query_token.strip() or None
    return None


async def verify_ws_auth(websocket: WebSocket, state: AppState) -> bool:
    """Enforce the auth policy on an incoming WebSocket and close on failure.

    Returns ``True`` when the connection is allowed to proceed and
    ``False`` after closing the socket with the appropriate code so
    the caller can ``return`` early. We close *before* accepting the
    handshake when authentication is missing/invalid so the browser
    receives an explicit failure rather than an opened-then-dropped
    socket.

    Close codes follow the RFC 6455 / IANA guidance:

    * ``1008`` (policy violation) for missing or wrong tokens; this is
      what most browser dev tools surface as "WebSocket closed by
      server" and matches the semantics of "your credentials are not
      acceptable".

    Caller pattern::

        @router.websocket("/ws/run/{sid}")
        async def ws_run(websocket: WebSocket, sid: str) -> None:
            state = websocket.app.state.terminalhack
            if not await verify_ws_auth(websocket, state):
                return
            await websocket.accept()
            ...
    """
    if state.token is None:
        return True

    presented = _extract_ws_token(websocket)
    if presented is None:
        # Use Starlette's "close before accept" behaviour: it sends an
        # HTTP 403 in response to the upgrade handshake, which is what
        # browsers will report as a failed WebSocket connection.
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return False

    if not hmac.compare_digest(
        presented.encode("utf-8"), state.token.encode("utf-8")
    ):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return False

    return True
