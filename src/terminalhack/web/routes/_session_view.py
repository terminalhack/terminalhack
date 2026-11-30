"""Shared session-display helpers used by the Home dashboard and the Sessions page.

Both pages render rows from :class:`terminalhack.storage.SessionIndex` with the
same derived fields (status pill, shortened id, device summary), so the
mapping logic lives here once.

Extracting these helpers also locks in the **JSON contract** seen by callers:
the Home dashboard and the Sessions list both speak the same row shape, which
means a curl-driven dashboard can switch between ``/`` and ``/sessions`` and
parse the rows with one decoder.

Design choices worth flagging:

* The helpers are pure functions over plain dicts — no Pydantic model, no
  ORM. The index returns dicts already, so adding a model would just buy us
  a second representation to keep in sync.
* The status mapping is a four-state finite enum (``running`` /
  ``success`` / ``failed`` / ``partial``). Anything else would force the
  templates to grow a fallback branch; we deliberately keep the set
  minimal so the display stays readable.
* ``_shorten_id`` and ``_summarize_devices`` accept tunable knobs but pick
  defaults that are appropriate for both the Dashboard *and* the Sessions
  table — changing them in one place therefore updates the whole UI.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

# Tunables exposed at module level so call-sites can pass non-default values
# without inventing fresh constants. The defaults match what both the Home
# dashboard and the Sessions list want today.
DEFAULT_ID_PREFIX = 8
DEFAULT_DEVICES_HEAD = 3


def session_status(row: dict[str, Any]) -> str:
    """Categorise an index row into one of the four display states.

    The status drives a colour swatch in the table; we collapse the raw
    ``ended_at`` / ``success_count`` / ``failed_count`` triplet into a
    single label so templates can stay branch-free.

    Returned values
    ---------------
    * ``"running"`` — ``ended_at`` is missing/empty (still in flight).
    * ``"success"`` — finished with no failures.
    * ``"failed"``  — finished with no successes (every device failed).
    * ``"partial"`` — finished with a mix of successes and failures.
    """
    if row.get("ended_at") in (None, ""):
        return "running"
    success = int(row.get("success_count") or 0)
    failed = int(row.get("failed_count") or 0)
    if failed == 0:
        # success >= 0 covers the zero-device edge case (nothing ran but
        # nothing failed either) — still "success" rather than "running".
        return "success"
    if success == 0:
        return "failed"
    return "partial"


def _format_started_at(started_at: str | datetime | None) -> str:
    if not started_at:
        return ""
    if isinstance(started_at, datetime):
        return started_at.strftime("%m-%d %H:%M")
    try:
        clean = started_at.replace("T", " ").replace("Z", "")
        parts = clean.split(":")
        if len(parts) >= 2:
            dt_part = parts[0] + ":" + parts[1]
            date_part, time_part = dt_part.split(" ")
            date_sub = "-".join(date_part.split("-")[1:])
            return f"{date_sub} {time_part}"
    except Exception:
        pass
    return str(started_at)[:16]


def shorten_id(session_id: str, *, length: int = DEFAULT_ID_PREFIX, started_at: str | datetime | None = None) -> str:
    """Return a short prefix of an id for compact UI display.

    We keep the full id available for click-through (the prefix is for
    display only) so accidentally using this in a URL gets caught
    immediately.
    """
    if not session_id:
        return ""
    short = session_id[:length]
    date_str = _format_started_at(started_at)
    if date_str:
        return f"{date_str} ({short})"
    return short


def summarize_devices(
    devices: list[str], *, max_shown: int = DEFAULT_DEVICES_HEAD
) -> dict[str, Any]:
    """Pre-compute a JSON-safe device summary for a session row.

    The shape is intentionally trivial — ``count`` / ``head`` / ``extra`` —
    so the templates can render the "first 3, +N" pattern without any Jinja
    arithmetic, and JSON consumers see exactly the same triple.
    """
    devices = list(devices or [])
    return {
        "count": len(devices),
        "head": devices[:max_shown],
        "extra": max(0, len(devices) - max_shown),
    }


def enrich_sessions(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Decorate raw index rows with the derived fields the templates use.

    We deliberately copy each row (rather than mutating in place) so the
    returned list is a clean projection independent of the underlying
    storage schema — adding a column to the SQLite schema later won't
    accidentally surface as a new public field on the JSON payload.

    Empty/missing fields are coerced to safe defaults so templates never
    have to guard against ``None``.
    """
    enriched: list[dict[str, Any]] = []
    for row in rows:
        sid = row.get("id", "")
        enriched.append(
            {
                "id": sid,
                "id_short": shorten_id(sid),
                # ``label`` is a free-form string; legacy rows may have an
                # empty value, so we substitute a stable placeholder rather
                # than letting an empty cell render as visual noise.
                "label": row.get("label", "") or "(unlabelled)",
                "started_at": row.get("started_at"),
                "ended_at": row.get("ended_at"),
                "duration_sec": float(row.get("duration_sec") or 0.0),
                "success_count": int(row.get("success_count") or 0),
                "failed_count": int(row.get("failed_count") or 0),
                "devices": summarize_devices(row.get("devices", [])),
                "status": session_status(row),
            }
        )
    return enriched
