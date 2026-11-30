"""Guardrails browser + inline regex tester.

Two URLs ship today, both speaking HTML and JSON via content negotiation:

* ``GET /guardrails``       — list every rule the server has loaded
  (built-ins + ``--guardrails-file`` extensions). Filterable by
  ``device_type`` and ``severity`` so operators can answer "which
  rules will fire on a Cisco IOS device?" without scrolling.
* ``GET /guardrails/test``  — run a command + optional device-type
  through the registry's match logic and return a structured verdict
  (matches, severities, the aggregated outcome). The HTML form on the
  index page swaps the result inline via HTMX; ``curl`` callers get the
  same data as JSON.

Why not just `evaluate()`?
--------------------------
:meth:`GuardrailPolicy.evaluate` is the right call for the engine, but
it requires a full :class:`GuardrailPolicy` (with bypass list and
confirm callback). The Guardrails page is a *read-only* surface — we
want to show "what would match if you ran this", not "what would
happen given the current operator's bypass flags". So we go through
the registry's :meth:`find_matches` directly and aggregate severity
client-side. This keeps the page faithful to "this is what the rule
set looks like" without baking in run-time policy decisions.

Why not POST for the tester?
----------------------------
The diff page settled this same question with the same answer: a GET
with query params is shareable. An operator can paste
``/guardrails/test?command=...`` into chat and the recipient sees the
same verdict. The tester input is short (commands are typically
<200 chars) so the URL length cost is irrelevant in practice.

Path-traversal / file access
----------------------------
None — the page reads only from the in-memory
:class:`GuardrailRegistry` constructed at startup. There is no on-disk
state to sandbox here.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response

from terminalhack.guardrails.models import (
    DEVICE_TYPE_WILDCARD,
    Guardrail,
    GuardrailMatch,
    GuardrailSeverity,
)
from terminalhack.guardrails.policy import GuardrailRegistry
from terminalhack.web.deps import require_auth
from terminalhack.web.routes._helpers import render, respond, wants_json
from terminalhack.web.state import AppState

router = APIRouter(tags=["guardrails"])


# ---------------------------------------------------------------------------
# Public knobs
# ---------------------------------------------------------------------------

# Severity filter values accepted by ``GET /guardrails``. ``""`` (empty)
# means "no filter" — we accept it explicitly so the HTML form's empty
# ``<option>`` round-trips without a parsing error.
ALLOWED_SEVERITY_FILTERS: tuple[str, ...] = (
    "",
    GuardrailSeverity.WARN.value,
    GuardrailSeverity.CONFIRM.value,
    GuardrailSeverity.BLOCK.value,
)

# Cap on the tester's command length. Real device commands are tens to
# low-hundreds of characters; the cap keeps the regex engine from being
# weaponised via pathological inputs (e.g. a 10MB string sent through
# the URL). 4096 is comfortably above any realistic command and below
# every sane proxy's URL/query-string limit.
TESTER_COMMAND_MAX_LEN = 4096


# ---------------------------------------------------------------------------
# Helpers — registry → JSON-friendly projection
# ---------------------------------------------------------------------------


def _collect_device_types(registry: GuardrailRegistry) -> list[str]:
    """Return every concrete device type referenced by any rule, sorted.

    The wildcard ``"*"`` is omitted from this list because it is not a
    device type users *select*; it is the implicit "applies to every
    type" scope. The ``device_type`` filter dropdown surfaces the
    wildcard separately as the "All device types" option, so leaving
    it out here avoids a redundant entry.
    """
    seen: set[str] = set()
    for rule in registry:
        for dt in rule.device_types:
            if dt == DEVICE_TYPE_WILDCARD:
                continue
            seen.add(dt)
    return sorted(seen)


def _project_guardrail(rule: Guardrail) -> dict[str, Any]:
    """Project a :class:`Guardrail` into a JSON-friendly dict.

    We deliberately do *not* include ``compiled_pattern`` (re.Pattern is
    not JSONable and operators don't need the compiled form) or any
    Pydantic internals. The shape mirrors the YAML schema so that a
    user could in principle copy a row out of the JSON payload and
    paste it into a guardrails extension file with only minor edits.
    """
    return {
        "name": rule.name,
        "description": rule.description,
        "pattern": rule.pattern,
        "device_types": list(rule.device_types),
        "severity": rule.severity.value,
        "applies_to_all": DEVICE_TYPE_WILDCARD in rule.device_types,
        # Pre-compute the default/effective confirmation message so the
        # UI can show operators *exactly* what would appear at the
        # interactive prompt, with the placeholder substitutions
        # demoed against generic ``<command>`` / ``<device>`` tokens.
        # The angle-bracket placeholders are deliberately distinct from
        # the ``{...}`` Python-format syntax so users don't mistake the
        # preview for a literal template string.
        "confirm_message_preview": rule.render_confirm_message(
            command="<command>",
            device="<device>",
        ),
    }


def _filter_rules(
    registry: GuardrailRegistry,
    *,
    device_type: str | None,
    severity: str | None,
) -> list[Guardrail]:
    """Apply the page filters and return the surviving rules in order.

    ``device_type``
        ``None`` / empty → no filter. ``"*"`` → only rules whose scope
        explicitly includes the wildcard (i.e. truly universal rules).
        Any concrete value → use the registry's
        :meth:`for_device_type` so wildcard rules are folded in. This
        mirrors the engine's evaluation behaviour: filtering by
        ``cisco_ios`` shows the rules that *would* be evaluated against
        a Cisco IOS device, including the universal ones.
    ``severity``
        ``None`` / empty → no filter. Otherwise must be one of
        ``warn`` / ``confirm`` / ``block``; anything else is a 400.
    """
    rules: list[Guardrail]
    if not device_type:
        rules = list(registry)
    elif device_type == DEVICE_TYPE_WILDCARD:
        # "Show me only the truly universal rules." Useful for spotting
        # accidentally over-broad rules in a custom extension file.
        rules = [r for r in registry if DEVICE_TYPE_WILDCARD in r.device_types]
    else:
        rules = list(registry.for_device_type(device_type))
    if severity:
        rules = [r for r in rules if r.severity.value == severity]
    return rules


# ---------------------------------------------------------------------------
# Helpers — tester payload assembly
# ---------------------------------------------------------------------------


def _project_match(match: GuardrailMatch) -> dict[str, Any]:
    """Project a :class:`GuardrailMatch` for the tester response.

    We pre-slice the matched fragment (``span``) out of the command so
    the UI can highlight it without re-running the regex client-side.
    Surfacing the fragment also makes the JSON payload self-explanatory
    — automated callers don't have to know how the spans index back
    into the command string.
    """
    start, end = match.span
    return {
        "guardrail": _project_guardrail(match.guardrail),
        "command": match.command,
        "span": [start, end],
        # Defensive slice: we trust ``span`` because it came from
        # ``re.search`` against the same command, but ``[start:end]``
        # never raises even if the indices were corrupted.
        "matched_fragment": match.command[start:end],
        "groups": list(match.groups),
    }


def _aggregate_severity(matches: tuple[GuardrailMatch, ...]) -> str:
    """Return the strictest severity across ``matches`` (block > confirm > warn).

    Distinct from :class:`GuardrailOutcome` because the tester does not
    apply any bypass list — we just want the *raw* aggregated severity
    so the operator sees what would happen with the registry as-is.
    Returns ``"none"`` when no match fired, which the template treats
    as the green / "no rule fires" state.

    The return values are deliberately the same strings used for the
    severity *filter* (``warn`` / ``confirm`` / ``block``), with
    ``"none"`` as a fourth value for the no-match case. This lets the
    template reuse one CSS-class lookup table for both the severity
    badges in the catalogue and the verdict pill in the tester.
    """
    if not matches:
        return "none"
    severities = {m.guardrail.severity for m in matches}
    if GuardrailSeverity.BLOCK in severities:
        return GuardrailSeverity.BLOCK.value
    if GuardrailSeverity.CONFIRM in severities:
        return GuardrailSeverity.CONFIRM.value
    return GuardrailSeverity.WARN.value


def _build_tester_result(
    registry: GuardrailRegistry,
    *,
    command: str,
    device_type: str | None,
) -> dict[str, Any]:
    """Run the registry's match logic and return a JSON-friendly verdict.

    The verdict packages everything the page (or a JSON caller) needs:

    * the inputs echoed back (so refreshes / bookmarks survive),
    * the list of matches, each with its compiled rule projected,
    * an aggregated severity ("block" / "confirm" / "warn" / "none")
      so the UI can pick a colour without re-implementing the
      precedence rules.

    No bypass logic is applied — the tester is a *registry* probe, not
    a policy probe; mixing the two would force the page to ask "which
    operator are we pretending to be?" for every check, which would
    obscure the fundamental "would this rule fire?" question.
    """
    matches = registry.find_matches(
        command=command,
        device_type=device_type,
    )
    return {
        "command": command,
        "device_type": device_type or "",
        "match_count": len(matches),
        "severity": _aggregate_severity(matches),
        "matches": [_project_match(m) for m in matches],
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get("/guardrails", response_class=Response, dependencies=[Depends(require_auth)])
async def guardrails_index(
    request: Request,
    device_type: str | None = Query(
        None,
        description=(
            "Optional device-type filter. Empty/omitted lists every rule. "
            "``*`` lists only universally-scoped rules (those with the "
            "wildcard scope). A concrete value (e.g. ``cisco_ios``) lists "
            "rules that would be evaluated for that device type — "
            "wildcard rules are folded in."
        ),
        max_length=64,
    ),
    severity: str | None = Query(
        None,
        description=(
            "Optional severity filter: warn / confirm / block. "
            "Empty/omitted lists every severity."
        ),
    ),
) -> Response:
    """Render the guardrails catalogue + tester form.

    Filters are URL-driven so an operator can deep-link directly to,
    say, "every block-severity rule for cisco_ios" — useful when
    discussing a specific class of rules with another engineer.
    """
    state: AppState = request.app.state.terminalhack
    registry = state.guardrail_registry

    # ``severity`` arrives as ``None`` when the param is omitted (the
    # default landing case for ``GET /guardrails``) and as ``""`` when
    # the HTML form is submitted with the empty "Any" option selected.
    # Both mean "no filter" — the explicit ``is not None`` check keeps
    # the missing-param case from tripping the membership test below,
    # which would otherwise reject the bare URL with a confusing 400.
    if severity is not None and severity not in ALLOWED_SEVERITY_FILTERS:
        # 400 (not 422) because this is a flat string filter, not a
        # parsed type — the FastAPI 422 message would mention "list of
        # allowed values" but obscure that the filter accepts an empty
        # string for the no-filter case.
        raise HTTPException(
            status_code=400,
            detail=(
                f"unknown severity filter {severity!r}; allowed: "
                f"{', '.join(filter(None, ALLOWED_SEVERITY_FILTERS))}"
            ),
        )

    filtered = _filter_rules(
        registry,
        device_type=device_type,
        severity=severity,
    )
    # Always project the *full* registry for the JSON payload's
    # ``device_types`` field so callers know what concrete types exist
    # without having to issue a second request with a different filter.
    device_types = _collect_device_types(registry)

    rules_json = [_project_guardrail(r) for r in filtered]

    return respond(
        request,
        template="guardrails.html",
        nav="guardrails",
        title="Guardrails",
        html_context={
            "rules": rules_json,
            "total_rules": len(registry),
            "filtered_count": len(filtered),
            "device_types": device_types,
            "severities": [
                GuardrailSeverity.WARN.value,
                GuardrailSeverity.CONFIRM.value,
                GuardrailSeverity.BLOCK.value,
            ],
            "filter": {
                "device_type": device_type or "",
                "severity": severity or "",
            },
            # An empty tester result is the "first page-load" state.
            # The HTMX swap target replaces this on submission.
            "tester_result": None,
            "tester_form": {
                "command": "",
                "device_type": device_type or "",
            },
        },
        json_payload={
            "total_rules": len(registry),
            "filtered_count": len(filtered),
            "rules": rules_json,
            "device_types": device_types,
            "severities": [
                GuardrailSeverity.WARN.value,
                GuardrailSeverity.CONFIRM.value,
                GuardrailSeverity.BLOCK.value,
            ],
            "filter": {
                "device_type": device_type or "",
                "severity": severity or "",
            },
        },
    )


@router.get(
    "/guardrails/test",
    response_class=Response,
    dependencies=[Depends(require_auth)],
)
async def guardrails_test(
    request: Request,
    command: str = Query(
        ...,
        description=(
            "Command text to evaluate against the registry. Required. "
            f"Capped at {TESTER_COMMAND_MAX_LEN} characters to keep the "
            "regex engine bounded."
        ),
        min_length=1,
        max_length=TESTER_COMMAND_MAX_LEN,
    ),
    device_type: str | None = Query(
        None,
        description=(
            "Optional device-type context for the evaluation. Empty / "
            "omitted means 'unknown device type', which only fires "
            "wildcard-scoped rules."
        ),
        max_length=64,
    ),
) -> Response:
    """Evaluate ``command`` against the registry and return the verdict.

    HTML callers (HTMX form swap) get a small fragment that drops into
    the tester result panel. JSON callers get a structured payload with
    every match. Both forms include the inputs echoed back so the
    response is self-contained and re-pasteable.
    """
    state: AppState = request.app.state.terminalhack
    registry = state.guardrail_registry

    # Empty string is normalised to ``None`` so the registry helper's
    # "unknown device type" branch is hit explicitly. We don't trim
    # whitespace because device-type names are validated by the
    # inventory loader and shouldn't ever contain stray spaces — if
    # someone really did, they'd get the wildcard-only behaviour, which
    # is the safer default.
    normalised_dt: str | None = device_type if device_type else None

    result = _build_tester_result(
        registry,
        command=command,
        device_type=normalised_dt,
    )

    # JSON callers get the verdict directly. HTMX/HTML callers get the
    # result *fragment* template (not a full page) so the form's
    # ``hx-target`` swap drops it cleanly into the result panel.
    if wants_json(request):
        return JSONResponse(result)

    return render(
        request,
        "_guardrails_tester_result.html",
        nav="guardrails",
        title="Guardrails · Tester",
        context={
            "tester_result": result,
        },
    )
