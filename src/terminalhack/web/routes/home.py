"""Landing dashboard route.

The home page is the first thing an operator sees after logging in. It
intentionally pulls only **read-only, cheap-to-compute** data so the
page is fast even when the inventory is large or the session log has
millions of rows:

* server identity (version, bind, auth mode, inventory path),
* inventory snapshot (device/group/tag counts plus the tag list),
* the most recent sessions from the SQLite index, with a derived
  ``status`` so the table conveys success/failure without the user
  having to read columns of integers.

Anything heavier — interactive charts, per-device drilldowns, live
exec — belongs on the dedicated nav pages.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response

from terminalhack.storage import SessionIndex
from terminalhack.web.deps import get_session_index, require_auth
from terminalhack.web.routes._helpers import respond
from terminalhack.web.routes._session_view import enrich_sessions
from terminalhack.web.state import AppState

router = APIRouter(tags=["home"])

# Shown both on the page and in the JSON payload. Small enough to be cheap,
# large enough to surface a meaningful run history. Operators wanting the
# full list use the dedicated /sessions page.
_RECENT_SESSIONS_LIMIT = 10


def _collect_inventory_snapshot(state: AppState) -> dict[str, Any]:
    """Same shape used on the Inventory page, kept here on purpose."""
    inv = state.inventory
    tags: set[str] = set()
    for d in inv.devices:
        tags.update(d.tags)
    sorted_tags = sorted(tags)
    return {
        "device_count": len(inv.devices),
        "group_count": len(inv.groups),
        "tag_count": len(sorted_tags),
        "tags": sorted_tags,
        "inventory_path": str(state.inventory_path),
    }


def _collect_server_info(state: AppState) -> dict[str, Any]:
    """Bind / auth / version triple so operators can sanity-check the server."""
    # Version comes from the FastAPI app via the templates global; we
    # re-import here so the JSON payload doesn't depend on Jinja state.
    from terminalhack import __version__

    return {
        "version": __version__,
        "bind_host": state.bind_host,
        "bind_port": state.bind_port,
        "auth_required": state.auth_required,
        "inventory_path": str(state.inventory_path),
    }


@router.get("/", response_class=Response)
async def home(
    request: Request,
    state: AppState = Depends(require_auth),
    index: SessionIndex = Depends(get_session_index),
) -> Response:
    """Render the dashboard (HTML or JSON via content negotiation)."""
    server = _collect_server_info(state)
    inventory = _collect_inventory_snapshot(state)
    sessions = enrich_sessions(index.list_sessions(limit=_RECENT_SESSIONS_LIMIT))

    json_payload = {
        "server": server,
        "inventory": inventory,
        "sessions": {
            "limit": _RECENT_SESSIONS_LIMIT,
            "total_recent": len(sessions),
            "items": sessions,
        },
    }

    return respond(
        request,
        template="home.html",
        nav="home",
        title="Dashboard",
        html_context={
            "server": server,
            "inventory": inventory,
            "sessions": sessions,
            "session_limit": _RECENT_SESSIONS_LIMIT,
        },
        json_payload=json_payload,
    )
