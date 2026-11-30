"""Login form for token-cookie issuance.

Only mounted, in practice, when the server is running in token-required
mode (non-loopback bind). On a loopback no-auth server every page is
already reachable without a token, so the login form is a no-op except
for the ``next=`` redirect plumbing.

The form itself is intentionally minimal: a single password input, a
submit button, and an optional ``next`` query parameter telling us
where to bounce the user after the cookie is set.
"""

from __future__ import annotations

import hmac

from fastapi import APIRouter, Depends, Form, Request, status
from fastapi.responses import RedirectResponse, Response

from terminalhack.web.auth import TOKEN_COOKIE
from terminalhack.web.deps import get_state
from terminalhack.web.routes._helpers import render
from terminalhack.web.state import AppState

router = APIRouter(tags=["auth"])


@router.get("/auth/login", response_class=Response)
async def login_form(
    request: Request,
    next: str = "/",
    error: str | None = None,
) -> Response:
    """Render the login form.

    Notes
    -----
    * No CSRF token is required because the form does not change any
      server state — submitting a wrong token just bounces back here.
    * ``next`` is taken straight from the query string and only used as
      a redirect target. We sanitise it to a same-origin path so the
      form cannot be abused as an open-redirect oracle.
    * The state dependency uses :func:`get_state` (not
      :func:`require_auth`) — this endpoint must be reachable *before*
      the user has supplied a token.
    """
    safe_next = _sanitize_next(next)
    return render(
        request,
        "login.html",
        nav="",
        title="Sign in",
        context={
            "next": safe_next,
            "error": error,
        },
    )


@router.post("/auth/login")
async def login_submit(
    request: Request,
    token: str = Form(""),
    next: str = Form("/"),
    state: AppState = Depends(get_state),
) -> Response:
    """Validate the submitted token and, on success, set the cookie.

    Outcomes
    --------
    * Auth disabled (loopback mode): pretend success and bounce to
      ``next``. We do not fail loudly because the form should keep
      working from bookmarks even if the operator restarts on
      loopback.
    * Token mismatch: re-render the form with an error message.
    * Token match: 303 redirect to ``next`` with the cookie set.
    """
    safe_next = _sanitize_next(next)

    if not state.auth_required:
        return RedirectResponse(safe_next, status_code=status.HTTP_303_SEE_OTHER)

    if not token or not state.token or not hmac.compare_digest(
        token.encode("utf-8"), state.token.encode("utf-8")
    ):
        return render(
            request,
            "login.html",
            nav="",
            title="Sign in",
            context={"next": safe_next, "error": "invalid token"},
            status_code=status.HTTP_403_FORBIDDEN,
        )

    response = RedirectResponse(safe_next, status_code=status.HTTP_303_SEE_OTHER)
    # ``samesite='strict'`` is appropriate: the GUI is operator-only and
    # has no cross-site flows. Cookie expiry is left at session-only;
    # operators can re-login after a browser restart, which is
    # consistent with a tool used for occasional admin sessions.
    response.set_cookie(
        TOKEN_COOKIE,
        token,
        httponly=True,
        secure=False,  # Loopback/HTTP is the common deployment.
        samesite="strict",
        path="/",
    )
    return response


@router.get("/auth/logout")
async def logout(request: Request) -> Response:
    """Drop the cookie and bounce to the login form."""
    response = RedirectResponse("/auth/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(TOKEN_COOKIE, path="/")
    return response


def _sanitize_next(value: str) -> str:
    """Reduce ``value`` to a safe same-origin path.

    Anything starting with a scheme, ``//``, or otherwise looking
    cross-origin is replaced with ``/``. This blocks the standard
    "open redirect via login next= parameter" attack class.
    """
    if not value:
        return "/"
    if value.startswith(("http://", "https://", "//", "javascript:", "data:")):
        return "/"
    if not value.startswith("/"):
        return "/"
    return value
