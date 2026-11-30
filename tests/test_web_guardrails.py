"""Guardrails route tests — catalogue, tester, filters, and security guards.

Two URL families ship today, both speaking HTML and JSON via content
negotiation:

* ``GET /guardrails``       — the catalogue page (HTML form + JSON dump
  of every loaded rule, filterable by ``device_type`` / ``severity``).
* ``GET /guardrails/test``  — the inline regex tester. HTMX callers
  receive an HTML fragment that swaps into the page; ``curl`` callers
  receive the same verdict as JSON.

The pattern mirrors :mod:`test_web_diff`: a real :class:`AppState`
constructed with a deterministic registry, a small :class:`TestClient`
fixture, and a few ad-hoc helpers when a test wants to swap in a
hand-built registry to exercise an aggregation edge case.

What this file covers
---------------------

* **Catalogue** (``GET /guardrails``):
   - HTML render shape (page title, nav slug, form wiring, rule rows).
   - JSON payload shape (``total_rules`` / ``filtered_count`` / ``rules``
     / ``device_types`` / ``severities`` / ``filter`` echo).
   - ``device_type`` filter — concrete, wildcard ``*``, unknown,
     omitted, empty.
   - ``severity`` filter — each enum value, omitted, empty, invalid.
   - Combined filters narrow the result set correctly.
   - Empty-state copy is filter-aware (no rules vs. no matching rules).
* **Tester** (``GET /guardrails/test``):
   - Match present → JSON projects every match with ``span``, groups,
     ``matched_fragment`` and aggregated severity.
   - No match → ``severity == "none"``, empty matches list, friendly
     "no rule fires" copy in the fragment.
   - Multiple rules of differing severities → strictest wins
     (block > confirm > warn).
   - Wildcard scope vs. concrete scope vs. omitted device_type behave
     as documented (empty device_type is normalised to "unknown").
   - HTMX (`HX-Request: true`) returns the fragment, not the full page.
   - Inputs are echoed back so the response is self-contained.
   - Capture groups are surfaced in the JSON payload.
   - FastAPI auto-validates ``min_length=1`` (422) and ``max_length``
     (422) on the ``command`` query string.
* **Auth gating** — both routes are wrapped by ``require_auth``; a
  single test per route is enough to prove the wiring (HTML callers
  redirect, JSON callers see 401, Bearer token unblocks them).
* **Custom registry override** — the AppState's ``guardrail_registry``
  is honoured rather than being hard-wired to the built-ins. We prove
  this by swapping in a tiny registry in a few targeted tests so the
  aggregation / filter assertions don't drift the day someone tweaks
  ``builtins.py``.

Why a single test file (not split per concern)
----------------------------------------------
The catalogue and tester share the same fixtures (registry, app,
client) and the seeding cost is essentially nil; keeping them together
keeps the navigation between related assertions cheap and avoids
duplicating the boilerplate for the registry override helper.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from terminalhack.guardrails.builtins import BUILTIN_GUARDRAILS
from terminalhack.guardrails.models import (
    DEVICE_TYPE_WILDCARD,
    Guardrail,
    GuardrailSeverity,
)
from terminalhack.guardrails.policy import GuardrailRegistry
from terminalhack.inventory import Device, Group, Inventory
from terminalhack.web.app import create_app
from terminalhack.web.routes.guardrails import (
    ALLOWED_SEVERITY_FILTERS,
    TESTER_COMMAND_MAX_LEN,
)
from terminalhack.web.state import AppState

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

# A throwaway inventory the guardrails routes never inspect (the page
# pulls everything off the registry on app.state) but the rest of the
# FastAPI app stack — base layout, auth dependency — needs an inventory
# to render. Mirrors test_web_diff._R1/_R2 so reviewers can pattern-match
# the shape across files.
_R1 = Device(
    name="r1",
    host="10.0.0.1",
    username="admin",
    device_type="cisco_ios",
    tags=("edge",),
)


def _make_inventory() -> Inventory:
    return Inventory(
        devices=(_R1,),
        groups=(Group(name="edge", devices=(_R1,), vars={}),),
    )


def _make_state(
    *,
    tmp_path: Path,
    token: str | None = None,
    registry: GuardrailRegistry | None = None,
) -> AppState:
    """Build an :class:`AppState` rooted at ``tmp_path``.

    ``registry`` defaults to the built-in registry (matching
    :class:`AppState`'s own default) so most tests get the realistic
    rule set without spelling it out. Tests that want a tightly
    controlled rule set pass an ad-hoc :class:`GuardrailRegistry` in.
    """
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    kwargs: dict[str, object] = {
        "inventory": _make_inventory(),
        "inventory_path": tmp_path / "inventory.yaml",
        "sessions_dir": sessions_dir,
        "index_db_path": tmp_path / "index.sqlite3",
        "token": token,
        "bind_host": "127.0.0.1",
        "bind_port": 8765,
    }
    if registry is not None:
        kwargs["guardrail_registry"] = registry
    return AppState(**kwargs)  # type: ignore[arg-type]


@pytest.fixture
def state(tmp_path: Path) -> AppState:
    return _make_state(tmp_path=tmp_path)


@pytest.fixture
def client(state: AppState) -> TestClient:
    # ``follow_redirects=False`` is essential for the auth tests below —
    # the HTML branch of ``require_auth`` returns a 303 we want to assert
    # on, not transparently chase.
    return TestClient(create_app(state), follow_redirects=False)


# Standard JSON-negotiation header used across the file. Pulled out as a
# constant so the intent ("force JSON content negotiation") is obvious
# even at glance and so a future Accept-header refactor only edits one
# place.
_JSON: dict[str, str] = {"accept": "application/json"}


# ---------------------------------------------------------------------------
# Built-in registry shape — locked in here so a drifted builtins.py
# breaks these tests loudly rather than silently changing the catalogue
# semantics this page promises.
# ---------------------------------------------------------------------------


def test_builtin_registry_shape_is_stable_for_ui_assertions() -> None:
    """Sanity check the built-in registry totals our catalogue tests rely on.

    If ``builtins.py`` grows or shrinks, this test is the canary that
    forces the catalogue assertions below to be re-evaluated. The
    breakdown counts mirror the structure of ``builtins.py`` so a
    failure here points straight at which family changed.
    """
    by_severity: dict[GuardrailSeverity, int] = {
        GuardrailSeverity.WARN: 0,
        GuardrailSeverity.CONFIRM: 0,
        GuardrailSeverity.BLOCK: 0,
    }
    for rule in BUILTIN_GUARDRAILS:
        by_severity[rule.severity] += 1

    # The catalogue tests below assume these numbers. If you intentionally
    # change the rule set, update the matching assertions further down.
    assert len(BUILTIN_GUARDRAILS) == 18
    assert by_severity[GuardrailSeverity.WARN] == 0
    assert by_severity[GuardrailSeverity.CONFIRM] == 11
    assert by_severity[GuardrailSeverity.BLOCK] == 7
    # No built-in is universally scoped today — we surface this in tests
    # that exercise the ``device_type=*`` filter so the empty-state
    # branch stays covered.
    assert all(DEVICE_TYPE_WILDCARD not in r.device_types for r in BUILTIN_GUARDRAILS)


# ---------------------------------------------------------------------------
# Catalogue — JSON shape
# ---------------------------------------------------------------------------


def test_catalogue_json_default_returns_full_registry(client: TestClient) -> None:
    """``GET /guardrails`` with no filters dumps every loaded rule.

    JSON callers get the same projection the HTML template renders —
    ``rules`` is the filtered list, ``total_rules`` and
    ``filtered_count`` agree, and the filter echo is empty.
    """
    r = client.get("/guardrails", headers=_JSON)
    assert r.status_code == 200
    data = r.json()

    assert data["total_rules"] == len(BUILTIN_GUARDRAILS)
    assert data["filtered_count"] == len(BUILTIN_GUARDRAILS)
    assert len(data["rules"]) == len(BUILTIN_GUARDRAILS)

    assert data["filter"] == {"device_type": "", "severity": ""}
    # Severities are surfaced in display order (warn → confirm → block)
    # so the filter dropdown can render them top-down without sorting.
    assert data["severities"] == ["warn", "confirm", "block"]


def test_catalogue_json_collects_concrete_device_types_only(
    client: TestClient,
) -> None:
    """``device_types`` lists every concrete type — wildcard is omitted.

    The wildcard scope is rendered as the implicit "All device types"
    option in the filter dropdown, so leaving it out of this list
    avoids a duplicated row.
    """
    data = client.get("/guardrails", headers=_JSON).json()
    assert data["device_types"] == [
        "arista_eos",
        "cisco_ios",
        "cisco_nxos",
        "cisco_xr",
        "generic",
        "juniper_junos",
        "linux",
    ]
    # Defence in depth: even if a future built-in adds a wildcard, the
    # _collect_device_types helper must continue to strip it from this
    # field. Pin it explicitly so the assertion message is clear.
    assert DEVICE_TYPE_WILDCARD not in data["device_types"]


def test_catalogue_rule_projection_includes_every_documented_field(
    client: TestClient,
) -> None:
    """Each rule projection carries the documented set of JSON-friendly fields.

    The shape matches the YAML schema (so an operator could paste a row
    back into a guardrails extension file with only minor edits) plus
    two derived fields the UI needs: ``applies_to_all`` and
    ``confirm_message_preview``.
    """
    data = client.get("/guardrails", headers=_JSON).json()
    sample = data["rules"][0]
    assert set(sample) == {
        "name",
        "description",
        "pattern",
        "device_types",
        "severity",
        "applies_to_all",
        "confirm_message_preview",
    }
    # No built-in rule is universal, so ``applies_to_all`` should be
    # False everywhere — proves we're computing the flag from
    # ``device_types`` rather than always hard-coding it.
    assert all(rule["applies_to_all"] is False for rule in data["rules"])
    # The preview substitutes our explicit ``<command>`` / ``<device>``
    # tokens (chosen distinct from Python format syntax so users don't
    # mistake the preview for a literal template string).
    assert all("<device>" in rule["confirm_message_preview"] for rule in data["rules"])


# ---------------------------------------------------------------------------
# Catalogue — device_type filter
# ---------------------------------------------------------------------------


def test_catalogue_device_type_concrete_filter_folds_in_wildcard_rules(
    tmp_path: Path,
) -> None:
    """``?device_type=cisco_ios`` returns the rules that *would* fire there.

    That means concrete-cisco_ios rules **plus** any wildcard rules.
    We swap in a tiny custom registry so the assertion stays
    deterministic regardless of how the built-ins evolve.
    """
    universal = Guardrail(
        name="universal-warn",
        description="Generic audit-trail rule.",
        pattern=r"audit",
        device_types=(DEVICE_TYPE_WILDCARD,),
        severity=GuardrailSeverity.WARN,
    )
    cisco_only = Guardrail(
        name="cisco-only-block",
        description="Cisco-specific destruction.",
        pattern=r"^\s*write\s+erase\b",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.BLOCK,
    )
    junos_only = Guardrail(
        name="junos-only-confirm",
        description="Junos-only.",
        pattern=r"^\s*request\s+system\s+reboot\b",
        device_types=("juniper_junos",),
        severity=GuardrailSeverity.CONFIRM,
    )
    custom = GuardrailRegistry((universal, cisco_only, junos_only))
    state = _make_state(tmp_path=tmp_path, registry=custom)
    c = TestClient(create_app(state), follow_redirects=False)

    data = c.get("/guardrails?device_type=cisco_ios", headers=_JSON).json()
    names = {r["name"] for r in data["rules"]}
    # Wildcard rule folds in alongside the cisco-only one; junos rule
    # is excluded because it doesn't apply to cisco_ios.
    assert names == {"universal-warn", "cisco-only-block"}
    assert data["filtered_count"] == 2
    assert data["total_rules"] == 3
    # The filter echo round-trips so the form re-selects the right
    # ``<option>`` after submission.
    assert data["filter"] == {"device_type": "cisco_ios", "severity": ""}


def test_catalogue_device_type_wildcard_filter_lists_only_universal_rules(
    tmp_path: Path,
) -> None:
    """``?device_type=*`` shows truly universal rules — useful for spotting overreach.

    Built-ins ship none today, so we use a custom registry to exercise
    both the "found a wildcard rule" branch and the "no concrete rules
    leak in" guard.
    """
    universal = Guardrail(
        name="universal-confirm",
        description="Universal rule.",
        pattern=r"foo",
        device_types=(DEVICE_TYPE_WILDCARD,),
        severity=GuardrailSeverity.CONFIRM,
    )
    concrete = Guardrail(
        name="concrete-warn",
        description="Concrete rule.",
        pattern=r"bar",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.WARN,
    )
    custom = GuardrailRegistry((universal, concrete))
    state = _make_state(tmp_path=tmp_path, registry=custom)
    c = TestClient(create_app(state), follow_redirects=False)

    data = c.get("/guardrails?device_type=*", headers=_JSON).json()
    names = {r["name"] for r in data["rules"]}
    assert names == {"universal-confirm"}
    assert data["filtered_count"] == 1


def test_catalogue_device_type_wildcard_filter_against_builtins_yields_empty(
    client: TestClient,
) -> None:
    """``?device_type=*`` against the built-ins is empty (no universal rules ship)."""
    data = client.get("/guardrails?device_type=*", headers=_JSON).json()
    assert data["rules"] == []
    assert data["filtered_count"] == 0
    # ``total_rules`` is unfiltered so callers can see "0 of 18" rather
    # than "0 of 0" and panic.
    assert data["total_rules"] == len(BUILTIN_GUARDRAILS)


def test_catalogue_device_type_unknown_value_returns_empty_list(
    client: TestClient,
) -> None:
    """An unknown concrete device type falls through to "no matches"."""
    data = client.get(
        "/guardrails?device_type=mikrotik_routeros",
        headers=_JSON,
    ).json()
    assert data["rules"] == []
    assert data["filtered_count"] == 0
    assert data["filter"]["device_type"] == "mikrotik_routeros"


def test_catalogue_device_type_empty_string_means_no_filter(
    client: TestClient,
) -> None:
    """The HTML form's empty "All" option submits ``device_type=`` — no filter.

    We exercise this distinct from "param omitted" because the route's
    helper treats both as "no filter" but takes different code paths
    (``Query(None)`` vs. truthy-empty falsy check).
    """
    data = client.get("/guardrails?device_type=", headers=_JSON).json()
    assert data["filtered_count"] == len(BUILTIN_GUARDRAILS)
    assert data["filter"]["device_type"] == ""


# ---------------------------------------------------------------------------
# Catalogue — severity filter
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("severity", "expected_count"),
    [
        ("warn", 0),
        ("confirm", 11),
        ("block", 7),
    ],
)
def test_catalogue_severity_filter_buckets_match_builtin_breakdown(
    client: TestClient,
    severity: str,
    expected_count: int,
) -> None:
    """``?severity=...`` returns the rule subset of that severity.

    Counts come from :func:`test_builtin_registry_shape_is_stable_for_ui_assertions`
    so the two tests fail together if the built-ins shift.
    """
    data = client.get(f"/guardrails?severity={severity}", headers=_JSON).json()
    assert data["filtered_count"] == expected_count
    # Each row's severity actually matches the filter — proves we
    # filter, not just count.
    assert all(rule["severity"] == severity for rule in data["rules"])


def test_catalogue_severity_filter_empty_string_is_no_filter(
    client: TestClient,
) -> None:
    """Empty string ``?severity=`` is the form's "Any" option — no filter."""
    data = client.get("/guardrails?severity=", headers=_JSON).json()
    assert data["filtered_count"] == len(BUILTIN_GUARDRAILS)


def test_catalogue_severity_filter_unknown_value_returns_400(
    client: TestClient,
) -> None:
    """Invalid severity → 400 with a self-explanatory error message."""
    r = client.get("/guardrails?severity=critical", headers=_JSON)
    assert r.status_code == 400
    detail = r.json()["detail"]
    # Error message lists the allowed values so a CLI caller can fix
    # their query without re-reading the source. Empty string is allowed
    # too but filtered out of the message — operators don't need to be
    # told to pass an empty string.
    assert "critical" in detail
    for sev in ALLOWED_SEVERITY_FILTERS:
        if sev:
            assert sev in detail


def test_catalogue_severity_filter_omitted_does_not_trip_validator(
    client: TestClient,
) -> None:
    """The bare ``GET /guardrails`` URL is a valid landing page (no 400).

    Regression test for an earlier bug where ``severity is None`` was
    treated as "unknown filter" and rejected with a confusing 400 the
    moment someone navigated straight to ``/guardrails``.
    """
    r = client.get("/guardrails", headers=_JSON)
    assert r.status_code == 200


# ---------------------------------------------------------------------------
# Catalogue — combined filters
# ---------------------------------------------------------------------------


def test_catalogue_combined_filters_intersect(client: TestClient) -> None:
    """Stacking ``device_type`` + ``severity`` narrows to the intersection.

    For ``cisco_ios`` we ship two block rules — ``cisco-write-erase``
    and ``cisco-format-flash``. The combined filter returns exactly
    those two. If a future built-in changes that, the assertion below
    will surface the drift in the same place reviewers expect to see
    catalogue counts.
    """
    data = client.get(
        "/guardrails?device_type=cisco_ios&severity=block",
        headers=_JSON,
    ).json()
    names = {r["name"] for r in data["rules"]}
    assert names == {"cisco-write-erase", "cisco-format-flash"}
    assert data["filter"] == {"device_type": "cisco_ios", "severity": "block"}


# ---------------------------------------------------------------------------
# Catalogue — HTML render
# ---------------------------------------------------------------------------


def test_catalogue_html_default_render_carries_full_chrome(client: TestClient) -> None:
    """A bare HTML ``GET /guardrails`` returns the full page, not a fragment.

    We assert on a few stable, structural anchors (nav slug, page
    title, rule-row identifier, tester form action). Chasing every
    Tailwind class would make the test brittle for no benefit.
    """
    r = client.get("/guardrails")
    assert r.status_code == 200
    body = r.text
    # Full page from base.html — body carries the active nav slug.
    assert 'data-nav="guardrails"' in body
    # Page title set via the standard ``title`` context key.
    assert "<title>Guardrails" in body
    # Tester form points at the test endpoint and uses the HTMX swap
    # target ID we assert on elsewhere.
    assert 'hx-get="/guardrails/test"' in body
    assert 'id="tester-result"' in body
    # Every built-in rule's name appears somewhere in the page so we
    # know the rule loop actually ran. Spot-check a few stable names
    # rather than enumerating all 18 (which would couple us to the
    # exact built-in list more than necessary).
    for name in ("cisco-write-erase", "linux-rm-rootfs", "junos-zeroize"):
        assert name in body


def test_catalogue_html_render_filtered_empty_state_invites_reset(
    client: TestClient,
) -> None:
    """Filter that matches nothing renders the "no matches" empty state.

    The empty-state copy distinguishes "the registry is empty" from
    "the filter excluded everything" because the remediation differs
    (load more rules vs. tweak the filter).
    """
    r = client.get("/guardrails?device_type=mikrotik_routeros")
    assert r.status_code == 200
    body = r.text
    assert "No rules match the current filter." in body
    # The reset link points back at the bare URL so a click clears the
    # active filter without remembering the old value.
    assert 'href="/guardrails"' in body


def test_catalogue_html_render_empty_registry_explains_how_to_load_rules(
    tmp_path: Path,
) -> None:
    """An empty registry is a distinct empty state with actionable copy.

    We exercise this with a custom registry so the test doesn't have
    to delete every built-in to get there.
    """
    custom = GuardrailRegistry(())
    state = _make_state(tmp_path=tmp_path, registry=custom)
    c = TestClient(create_app(state), follow_redirects=False)

    body = c.get("/guardrails").text
    assert "The registry is empty." in body
    # Mentions the CLI flag operators use to load extensions — keeps
    # the page actionable without forcing them back to docs.
    assert "--guardrails-file" in body


# ---------------------------------------------------------------------------
# Catalogue — auth gating
# ---------------------------------------------------------------------------


def test_catalogue_requires_auth_when_token_set(tmp_path: Path) -> None:
    """``GET /guardrails`` honours the bearer-token auth wrapper.

    JSON callers see a clean 401; HTML callers redirect to the login
    page with ``?next=`` preserved so they land back on the right URL
    after authenticating. Mirrors the diff route's auth contract.
    """
    state = _make_state(tmp_path=tmp_path, token="s3cret")
    c = TestClient(create_app(state), follow_redirects=False)

    r = c.get("/guardrails", headers=_JSON)
    assert r.status_code == 401
    r = c.get("/guardrails")
    assert r.status_code == 303
    assert r.headers["location"].startswith("/auth/login?next=")
    # With the right Bearer token the page loads.
    r = c.get(
        "/guardrails",
        headers={"accept": "application/json", "authorization": "Bearer s3cret"},
    )
    assert r.status_code == 200


# ---------------------------------------------------------------------------
# Tester — JSON
# ---------------------------------------------------------------------------


def test_tester_match_returns_aggregated_severity_and_match_details(
    client: TestClient,
) -> None:
    """A command that fires a confirm rule projects every documented field.

    ``cisco-reload`` is a stable built-in that fires on bare ``reload``
    against a Cisco IOS device. We pin its name + severity so this
    test signals exactly what to update if the rule were ever renamed.
    """
    r = client.get(
        "/guardrails/test",
        params={"command": "reload", "device_type": "cisco_ios"},
        headers=_JSON,
    )
    assert r.status_code == 200
    data = r.json()
    # Inputs are echoed back so the response is self-contained — a
    # bookmark or shared link still tells you what was tested.
    assert data["command"] == "reload"
    assert data["device_type"] == "cisco_ios"
    # One match, severity == confirm (cisco-reload's severity).
    assert data["match_count"] >= 1
    assert data["severity"] == "confirm"
    names = {m["guardrail"]["name"] for m in data["matches"]}
    assert "cisco-reload" in names
    # Every match carries the documented fields.
    sample = next(m for m in data["matches"] if m["guardrail"]["name"] == "cisco-reload")
    assert set(sample) == {
        "guardrail",
        "command",
        "span",
        "matched_fragment",
        "groups",
    }
    start, end = sample["span"]
    assert sample["matched_fragment"] == "reload"[start:end]


def test_tester_block_severity_takes_precedence_over_confirm_and_warn(
    tmp_path: Path,
) -> None:
    """When multiple rules of differing severities match, ``block`` wins.

    Built-ins don't overlap by design, so we assemble a custom registry
    with three intentionally overlapping patterns to exercise the
    aggregator's precedence ladder.
    """
    warn = Guardrail(
        name="warn-rule",
        description="warn",
        pattern=r"foo",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.WARN,
    )
    confirm = Guardrail(
        name="confirm-rule",
        description="confirm",
        pattern=r"foo",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.CONFIRM,
    )
    block = Guardrail(
        name="block-rule",
        description="block",
        pattern=r"foo",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.BLOCK,
    )
    custom = GuardrailRegistry((warn, confirm, block))
    state = _make_state(tmp_path=tmp_path, registry=custom)
    c = TestClient(create_app(state), follow_redirects=False)

    data = c.get(
        "/guardrails/test",
        params={"command": "foo", "device_type": "cisco_ios"},
        headers=_JSON,
    ).json()
    assert data["match_count"] == 3
    assert data["severity"] == "block"
    # All three matches surface in the payload — the page surfaces
    # warns alongside the dominant verdict so operators don't lose
    # the audit-trail rules from view.
    names = {m["guardrail"]["name"] for m in data["matches"]}
    assert names == {"warn-rule", "confirm-rule", "block-rule"}


def test_tester_confirm_wins_over_warn_when_no_block_present(tmp_path: Path) -> None:
    """``confirm`` outranks ``warn`` when ``block`` isn't in the match set."""
    warn = Guardrail(
        name="warn-rule",
        description="warn",
        pattern=r"foo",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.WARN,
    )
    confirm = Guardrail(
        name="confirm-rule",
        description="confirm",
        pattern=r"foo",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.CONFIRM,
    )
    custom = GuardrailRegistry((warn, confirm))
    state = _make_state(tmp_path=tmp_path, registry=custom)
    c = TestClient(create_app(state), follow_redirects=False)

    data = c.get(
        "/guardrails/test",
        params={"command": "foo", "device_type": "cisco_ios"},
        headers=_JSON,
    ).json()
    assert data["severity"] == "confirm"


def test_tester_no_match_returns_severity_none(client: TestClient) -> None:
    """A benign command produces an empty match list and severity "none".

    "none" is a fourth value distinct from the WARN/CONFIRM/BLOCK
    enum because the template uses it to drive the green / "no rule
    fires" pill, and clamping it onto WARN would mis-colour the UI.
    """
    data = client.get(
        "/guardrails/test",
        params={"command": "show version", "device_type": "cisco_ios"},
        headers=_JSON,
    ).json()
    assert data["match_count"] == 0
    assert data["severity"] == "none"
    assert data["matches"] == []


def test_tester_capture_groups_surface_in_payload(tmp_path: Path) -> None:
    """Numeric / named regex groups are exposed in the JSON match payload.

    Authors often want to feed the captured value into a downstream
    tool (an IOC search, a CMDB lookup); surfacing groups means
    callers don't have to re-run the regex client-side.
    """
    rule = Guardrail(
        name="capture-rule",
        description="capture",
        pattern=r"^\s*reload\s+in\s+(\d+)\s*$",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.CONFIRM,
    )
    custom = GuardrailRegistry((rule,))
    state = _make_state(tmp_path=tmp_path, registry=custom)
    c = TestClient(create_app(state), follow_redirects=False)

    data = c.get(
        "/guardrails/test",
        params={"command": "reload in 30", "device_type": "cisco_ios"},
        headers=_JSON,
    ).json()
    assert data["match_count"] == 1
    assert data["matches"][0]["groups"] == ["30"]
    # ``matched_fragment`` covers the whole regex span, which here is
    # the entire input.
    assert data["matches"][0]["matched_fragment"] == "reload in 30"


def test_tester_omitted_device_type_only_fires_wildcard_rules(
    tmp_path: Path,
) -> None:
    """Empty / omitted ``device_type`` = "unknown device" — wildcard-only.

    This is the safe-by-default branch documented in the route's
    docstring: an unknown device type only triggers rules that have
    explicitly opted into the wildcard scope.
    """
    universal = Guardrail(
        name="universal-confirm",
        description="universal",
        pattern=r"^\s*reload\b",
        device_types=(DEVICE_TYPE_WILDCARD,),
        severity=GuardrailSeverity.CONFIRM,
    )
    concrete = Guardrail(
        name="cisco-only-confirm",
        description="cisco only",
        pattern=r"^\s*reload\b",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.CONFIRM,
    )
    custom = GuardrailRegistry((universal, concrete))
    state = _make_state(tmp_path=tmp_path, registry=custom)
    c = TestClient(create_app(state), follow_redirects=False)

    # Omitted device_type — only the wildcard rule fires.
    data = c.get(
        "/guardrails/test",
        params={"command": "reload"},
        headers=_JSON,
    ).json()
    assert {m["guardrail"]["name"] for m in data["matches"]} == {"universal-confirm"}

    # Empty string is normalised to None inside the route, so the
    # behaviour is the same as omitting the param.
    data = c.get(
        "/guardrails/test",
        params={"command": "reload", "device_type": ""},
        headers=_JSON,
    ).json()
    assert {m["guardrail"]["name"] for m in data["matches"]} == {"universal-confirm"}

    # Concrete device_type folds in both — the wildcard rule plus the
    # cisco-specific rule.
    data = c.get(
        "/guardrails/test",
        params={"command": "reload", "device_type": "cisco_ios"},
        headers=_JSON,
    ).json()
    assert {m["guardrail"]["name"] for m in data["matches"]} == {
        "universal-confirm",
        "cisco-only-confirm",
    }


def test_tester_concrete_only_registry_with_no_device_type_returns_no_match(
    tmp_path: Path,
) -> None:
    """When no rule has wildcard scope, omitting device_type yields no matches.

    Symmetric to the previous test — proves the "unknown device" branch
    really does require an explicit wildcard opt-in rather than falling
    through to "evaluate every rule".
    """
    concrete = Guardrail(
        name="cisco-only",
        description="cisco only",
        pattern=r"foo",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.CONFIRM,
    )
    custom = GuardrailRegistry((concrete,))
    state = _make_state(tmp_path=tmp_path, registry=custom)
    c = TestClient(create_app(state), follow_redirects=False)

    data = c.get(
        "/guardrails/test",
        params={"command": "foo"},
        headers=_JSON,
    ).json()
    assert data["match_count"] == 0
    assert data["severity"] == "none"


# ---------------------------------------------------------------------------
# Tester — HTML / HTMX
# ---------------------------------------------------------------------------


def test_tester_htmx_request_returns_fragment_not_full_page(
    client: TestClient,
) -> None:
    """``HX-Request: true`` short-circuits to the result fragment.

    The fragment is what the form's ``hx-target`` swaps in, so it
    must not carry the full ``<html>`` / ``<body>`` chrome (which
    would nest a second page inside the existing one).
    """
    r = client.get(
        "/guardrails/test",
        params={"command": "write erase", "device_type": "cisco_ios"},
        headers={"hx-request": "true"},
    )
    assert r.status_code == 200
    body = r.text
    # Fragment doesn't extend base.html so the body wrapper is absent.
    assert 'data-nav="guardrails"' not in body
    assert "<title>" not in body
    # The fragment surfaces the verdict pill text + the matched rule
    # name so the swap target shows operators what fired.
    assert "block" in body.lower()
    assert "cisco-write-erase" in body


def test_tester_htmx_no_match_renders_friendly_empty_verdict(
    client: TestClient,
) -> None:
    """When nothing matches, the fragment renders the green "no rule fires" state."""
    r = client.get(
        "/guardrails/test",
        params={"command": "show version", "device_type": "cisco_ios"},
        headers={"hx-request": "true"},
    )
    assert r.status_code == 200
    body = r.text
    # The empty-state copy in _guardrails_tester_result.html. We pin
    # on the distinctive substring rather than the full sentence so a
    # minor wording tweak doesn't break the test.
    assert "No guardrail" in body


# ---------------------------------------------------------------------------
# Tester — input validation
# ---------------------------------------------------------------------------


def test_tester_missing_command_param_is_a_422(client: TestClient) -> None:
    """``command`` is required — FastAPI returns 422 when it's missing."""
    r = client.get("/guardrails/test", headers=_JSON)
    assert r.status_code == 422


def test_tester_empty_command_is_a_422(client: TestClient) -> None:
    """``command`` enforces ``min_length=1`` — empty string is 422."""
    r = client.get("/guardrails/test", params={"command": ""}, headers=_JSON)
    assert r.status_code == 422


def test_tester_oversized_command_is_a_422(client: TestClient) -> None:
    """``command`` is capped at ``TESTER_COMMAND_MAX_LEN`` to bound regex work.

    The cap is well above any realistic command (4096 chars) and below
    every sane proxy's URL limit, so the only way to hit this is by
    deliberately weaponising the URL — exactly the case we want to
    reject.
    """
    payload = "x" * (TESTER_COMMAND_MAX_LEN + 1)
    r = client.get("/guardrails/test", params={"command": payload}, headers=_JSON)
    assert r.status_code == 422


def test_tester_oversized_device_type_is_a_422(client: TestClient) -> None:
    """``device_type`` carries a defensive ``max_length=64`` cap."""
    r = client.get(
        "/guardrails/test",
        params={"command": "show version", "device_type": "x" * 65},
        headers=_JSON,
    )
    assert r.status_code == 422


# ---------------------------------------------------------------------------
# Tester — auth gating
# ---------------------------------------------------------------------------


def test_tester_requires_auth_when_token_set(tmp_path: Path) -> None:
    """``GET /guardrails/test`` is gated behind the bearer token.

    Same contract as the catalogue: 401 for JSON, 303 to login for
    HTML. Proves both routes share the same dependency wiring.
    """
    state = _make_state(tmp_path=tmp_path, token="s3cret")
    c = TestClient(create_app(state), follow_redirects=False)

    r = c.get("/guardrails/test?command=reload", headers=_JSON)
    assert r.status_code == 401
    r = c.get("/guardrails/test?command=reload")
    assert r.status_code == 303
    assert r.headers["location"].startswith("/auth/login?next=")
    # With the right Bearer token the verdict comes through.
    r = c.get(
        "/guardrails/test?command=reload&device_type=cisco_ios",
        headers={"accept": "application/json", "authorization": "Bearer s3cret"},
    )
    assert r.status_code == 200
    assert r.json()["severity"] == "confirm"


# ---------------------------------------------------------------------------
# Custom-registry override is honoured everywhere
# ---------------------------------------------------------------------------


def test_app_state_registry_override_is_used_by_both_routes(tmp_path: Path) -> None:
    """A non-default ``guardrail_registry`` propagates to both endpoints.

    Belt-and-braces test for the AppState plumbing: we pass a custom
    registry with one tagged rule, then verify it shows up in the
    catalogue and that the tester's verdict comes from that same
    registry (not the built-ins).
    """
    sentinel = Guardrail(
        name="sentinel-only",
        description="Only rule loaded; proves custom registry is in use.",
        pattern=r"^sentinel$",
        device_types=("cisco_ios",),
        severity=GuardrailSeverity.WARN,
    )
    custom = GuardrailRegistry((sentinel,))
    state = _make_state(tmp_path=tmp_path, registry=custom)
    c = TestClient(create_app(state), follow_redirects=False)

    # Catalogue surfaces only the sentinel rule.
    catalogue = c.get("/guardrails", headers=_JSON).json()
    assert catalogue["total_rules"] == 1
    assert [r["name"] for r in catalogue["rules"]] == ["sentinel-only"]

    # Tester's matches come from the same custom registry.
    verdict = c.get(
        "/guardrails/test",
        params={"command": "sentinel", "device_type": "cisco_ios"},
        headers=_JSON,
    ).json()
    assert verdict["match_count"] == 1
    assert verdict["matches"][0]["guardrail"]["name"] == "sentinel-only"
    assert verdict["severity"] == "warn"


def test_app_state_default_registry_is_the_builtin_one(tmp_path: Path) -> None:
    """Omitting ``guardrail_registry`` from AppState picks up the built-ins.

    Pinning this protects every test that relies on the default factory
    (and the CLI path that does the same) from a silent regression
    where the field becomes Optional[None].
    """
    state = _make_state(tmp_path=tmp_path)  # no registry override
    assert len(state.guardrail_registry) == len(BUILTIN_GUARDRAILS)
    # Spot-check a stable name to confirm the *contents* are right, not
    # just the count.
    names = {r.name for r in state.guardrail_registry}
    assert "cisco-write-erase" in names
