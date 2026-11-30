"""Shared response helpers for the route modules.

The two recurring needs are:

* deciding whether a given request wants HTML or JSON, and
* rendering a Jinja2 template with the standard context (request,
  current navigation slug, page title) without each route having to
  re-spell those keys.

Centralising them keeps the route handlers readable and prevents
inconsistent template invocations from creeping in over time.
"""

from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.templating import Jinja2Templates


def wants_json(request: Request) -> bool:
    """Return ``True`` when the caller has signalled a JSON response.

    Resolution order, picked to match common conventions:

    1. ``HX-Request: true`` is treated as **HTML** — HTMX exchanges
       are HTML fragment swaps.
    2. ``Accept: application/json`` (and HTML not preferred) → JSON.
    3. URL ends in ``.json`` → JSON.
    4. Anything else → HTML.

    The function never raises: a missing/invalid Accept header simply
    falls through to HTML.
    """
    if request.headers.get("hx-request", "").lower() == "true":
        return False
    accept = request.headers.get("accept", "")
    if "application/json" in accept and "text/html" not in accept:
        return True
    return request.url.path.endswith(".json")


def get_templates(request: Request) -> Jinja2Templates:
    """Fetch the shared :class:`Jinja2Templates` instance from app state."""
    templates = getattr(request.app.state, "templates", None)
    if templates is None:
        # Same defensive guard pattern as deps.get_state — clearer than
        # ``AttributeError: 'State' object has no attribute 'templates'``.
        raise RuntimeError("terminalhack web app initialized without templates")
    assert isinstance(templates, Jinja2Templates)
    return templates


def render(
    request: Request,
    template: str,
    *,
    nav: str,
    title: str,
    context: dict[str, Any] | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    """Render ``template`` with the standard context preloaded.

    ``nav`` matches the ``data-nav`` attribute on the sidebar entries
    in ``base.html`` so the active link gets highlighted automatically.
    ``title`` ends up in the ``<title>`` tag and the page header.

    Extra keys go through ``context`` and override the defaults if a
    name collides — handy for one-off pages that want to disable the
    sidebar, for instance, by passing ``nav=""``.
    """
    templates = get_templates(request)
    # Modern Starlette ``TemplateResponse`` takes ``request`` and ``name``
    # as separate positional arguments; the request also lands in the
    # context automatically, so we don't need to repeat it here. Passing
    # the dict in the old positional slot used to silently work but now
    # raises a confusing ``TypeError`` from Jinja2's LRU cache because the
    # template name and the context end up swapped.
    base_context: dict[str, Any] = {
        "nav": nav,
        "title": title,
    }
    if context:
        base_context.update(context)
    return templates.TemplateResponse(
        request,
        template,
        base_context,
        status_code=status_code,
    )


def respond(
    request: Request,
    *,
    template: str,
    nav: str,
    title: str,
    html_context: dict[str, Any] | None = None,
    json_payload: dict[str, Any] | list[Any] | None = None,
    status_code: int = 200,
) -> Response:
    """Render either an HTML page or a JSON payload, picked by content negotiation.

    Routes that want to serve both browsers and ``curl`` from the same
    URL call this once with both representations; the helper handles
    the negotiation. Routes that are HTML- or JSON-only should just
    return the appropriate response directly.
    """
    if wants_json(request):
        if json_payload is None:
            raise ValueError(
                f"route {request.url.path!r} negotiated JSON but did "
                "not supply json_payload"
            )
        return JSONResponse(json_payload, status_code=status_code)
    return render(
        request,
        template,
        nav=nav,
        title=title,
        context=html_context,
        status_code=status_code,
    )
