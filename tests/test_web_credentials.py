"""Credentials route tests — write-only OS-keyring management surface.

The credentials page is the web counterpart to ``terminalhack creds set`` and
``terminalhack creds delete``. It surfaces every keyring identifier
referenced from the inventory, lets an operator stash, rotate, or remove a
secret, and never sends stored values back to the browser.

What this file covers
---------------------

* **Validation parity.** ``_IDENTIFIER_RE`` must agree byte-for-byte with
  :data:`terminalhack.inventory.models._NAME_RE`. The two regexes are
  duplicated on purpose (the inventory regex isn't a public API), so we
  pin equality here as a structural drift sentinel.
* **Internal helpers.** ``_validate_identifier``, ``_validate_secret_value``,
  and ``_collect_inventory_references`` get direct unit tests so a regression
  in one of them fails as a sharp single-test failure rather than a
  shotgun blast across the request integration tests below.
* **GET /credentials (HTML and JSON).**
   - JSON projection shape: ``summary`` + ``entries`` + ``backend``.
   - Entries reflect inventory references *only* — orphan keyring entries
     are deliberately not enumerated.
   - ``status`` is the documented tri-state: ``present`` / ``missing``
     / ``unknown`` (for keyring-backend failures).
   - ``?msg=…`` lights up a green flash on HTML, never on JSON, gets
     length-capped to 512 chars, and is HTML-escaped before rendering.
   - HTML chrome (nav slug, page title, form fields, summary counters,
     empty-state copy) renders correctly.
   - Backend diagnostic surfaces the active backend name or its error.
   - The write-only contract is pinned: stored secrets never round-trip
     through the rendered HTML.
* **POST /credentials/set.**
   - Happy path: writes the cleaned identifier into the keyring, then
     redirects (303 for plain forms, ``HX-Redirect`` for HTMX) to a
     ``GET /credentials?msg=…`` that renders the green success flash.
   - Validation failure: re-renders the page in place with the typed
     identifier preserved (HTML-escaped); the secret value is never
     echoed back.
   - Keyring backend failure: same in-place re-render with the keyring's
     error string surfaced verbatim.
   - JSON callers see 400 for validation errors and 500 for backend
     failures, matching the route's documented status mapping.
* **POST /credentials/delete.**
   - Existing entry: removed, success flash mentions deletion.
   - Missing entry: idempotent success, flash explains nothing changed.
   - HTMX, plain form, and JSON paths share the validation contract.
   - Backend failure surfaces with the same shape as the set endpoint.
* **Auth gating.** A token-protected app redirects HTML callers to the
  login page (303 → ``/auth/login?next=…``) and returns 401 to JSON
  callers; valid bearer tokens unblock both. Mirrors the contract proven
  for the diff and guardrails routes.

Test isolation
--------------
The autoused :func:`keyring_backend` fixture replaces the four
``keyring`` module functions the routes touch with an in-memory backend.
This prevents any test from accidentally writing to the operator's real
OS keyring even if a future regression skips the explicit ``monkeypatch``
in a single test. Tests that need a *broken* backend override individual
``keyring.*`` functions on top of the fixture.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient
from keyring.errors import KeyringError, PasswordDeleteError

from terminalhack.inventory import (
    Device,
    DeviceAuth,
    Group,
    Inventory,
    JumpHost,
)
from terminalhack.inventory.models import _NAME_RE
from terminalhack.web.app import create_app
from terminalhack.web.routes.credentials import (
    _IDENTIFIER_RE,
    SECRET_VALUE_MAX_LEN,
    _collect_inventory_references,
    _validate_identifier,
    _validate_secret_value,
)
from terminalhack.web.state import AppState

# ---------------------------------------------------------------------------
# Keyring backend (autoused — no test ever talks to the real OS keyring)
# ---------------------------------------------------------------------------


class _FakeKeyring:
    """In-memory keyring backend used in place of the real OS keyring.

    The instance also doubles as the value returned by
    :func:`keyring.get_keyring`, so the page footer renders a stable
    backend name (``_FakeKeyring``) regardless of the host OS the tests
    happen to run on. Tests preload secrets through ``store`` directly;
    the methods on this class are the ones the route layer ultimately
    reaches via the patched ``keyring.*`` module functions.
    """

    def __init__(self) -> None:
        # Public dict so tests can pre-populate or assert on side effects
        # without going through the patched module-level functions.
        self.store: dict[str, str] = {}

    # Mirror the surface the route module touches ------------------------

    def set_password(self, service: str, name: str, value: str) -> None:
        # KEYRING_SERVICE is pinned in tests so a typo in the route module
        # would surface here rather than silently writing under "" or the
        # wrong service. Same intent for get/delete below.
        assert service == "terminalhack"
        self.store[name] = value

    def get_password(self, service: str, name: str) -> str | None:
        assert service == "terminalhack"
        return self.store.get(name)

    def delete_password(self, service: str, name: str) -> None:
        assert service == "terminalhack"
        if name not in self.store:
            # Mirror real backend behaviour — a missing entry raises.
            # ``delete_secret`` in auth.credentials guards against this
            # by getting the entry first, so we should never see this
            # triggered via the route in normal flow. The defensive
            # raise catches accidental direct calls.
            raise PasswordDeleteError(f"{name!r} not in fake keyring")
        del self.store[name]

    def get_keyring(self) -> _FakeKeyring:
        # Surfaced via type(self).__name__ in _backend_status so the
        # page footer reports a stable, deterministic backend label.
        return self


@pytest.fixture(autouse=True)
def keyring_backend(monkeypatch: pytest.MonkeyPatch) -> _FakeKeyring:
    """Install an in-memory keyring shared by the route module + auth helper.

    Patching the four functions on the ``keyring`` module is enough to
    catch every call site in the credentials code path:

    * ``terminalhack.web.routes.credentials._identifier_in_keyring``
      calls ``keyring.get_password`` directly.
    * ``terminalhack.web.routes.credentials._backend_status`` calls
      ``keyring.get_keyring``.
    * ``terminalhack.auth.credentials.store_secret`` and ``delete_secret``
      call ``keyring.{set,get,delete}_password`` — and the route module
      re-exports those helpers as-is.

    Autouse so even a test that forgets the parameter still gets the
    isolation; the operator's real keyring is never written.
    """
    fake = _FakeKeyring()
    monkeypatch.setattr("keyring.set_password", fake.set_password)
    monkeypatch.setattr("keyring.get_password", fake.get_password)
    monkeypatch.setattr("keyring.delete_password", fake.delete_password)
    monkeypatch.setattr("keyring.get_keyring", fake.get_keyring)
    return fake


# ---------------------------------------------------------------------------
# Inventory shape — exercises every credential reference role the page
# surfaces (device password, enable secret, jump host password) plus an
# identifier shared between two devices so the de-dup path is covered and
# a reference-free device so the "skipped" branch is exercised too.
# ---------------------------------------------------------------------------

_R1 = Device(
    name="r1",
    host="10.0.0.1",
    username="admin",
    device_type="cisco_ios",
    auth=DeviceAuth(
        password_var="r1-password",
        enable_password_var="r1-enable",
    ),
)
_R2 = Device(
    name="r2",
    host="10.0.0.2",
    username="admin",
    device_type="cisco_nxos",
    auth=DeviceAuth(
        # Same identifier as r1's password — proves the references list
        # aggregates instead of overwriting.
        password_var="r1-password",
    ),
    jump_host=JumpHost(
        host="bastion.example.com",
        username="jump",
        password_var="bastion-password",
    ),
)
_R3 = Device(
    # No credential references at all — should never appear on the page.
    name="r3",
    host="10.0.0.3",
    username="admin",
    device_type="linux",
)


def _make_inventory(*, devices: tuple[Device, ...] | None = None) -> Inventory:
    """Build an :class:`Inventory` with the standard test devices.

    Defaults to ``(r1, r2, r3)``, which between them reference three
    distinct identifiers (``r1-password``, ``r1-enable``,
    ``bastion-password``) plus one no-reference device. Tests that
    want a different shape pass their own tuple in.
    """
    if devices is None:
        devices = (_R1, _R2, _R3)
    return Inventory(
        devices=devices,
        groups=(Group(name="all", devices=devices, vars={}),),
    )


def _make_state(
    *,
    tmp_path: Path,
    token: str | None = None,
    inventory: Inventory | None = None,
) -> AppState:
    """Build an :class:`AppState` rooted at ``tmp_path``.

    Mirrors the helper in ``test_web_guardrails`` so reviewers can
    pattern-match the shape across files. ``token=None`` (the default)
    disables auth, which is what the bulk of the tests want; the auth
    gating tests supply a real value to flip the auth wrapper on.
    """
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    return AppState(
        inventory=inventory if inventory is not None else _make_inventory(),
        inventory_path=tmp_path / "inventory.yaml",
        sessions_dir=sessions_dir,
        index_db_path=tmp_path / "index.sqlite3",
        token=token,
        bind_host="127.0.0.1",
        bind_port=8765,
    )


@pytest.fixture
def state(tmp_path: Path) -> AppState:
    return _make_state(tmp_path=tmp_path)


@pytest.fixture
def client(state: AppState) -> Iterator[TestClient]:
    # ``follow_redirects=False`` is essential: the success path returns
    # a 303, and the auth path returns a different 303. Both are
    # asserted on, so we never want the client to silently chase them.
    with TestClient(create_app(state), follow_redirects=False) as c:
        yield c


# Standard JSON / HTMX header overrides. Pulled out as constants so the
# intent ("force JSON content negotiation" / "pretend to be HTMX") is
# obvious at glance and so a future header-naming refactor only edits
# one place.
_JSON: dict[str, str] = {"accept": "application/json"}
_HTMX: dict[str, str] = {"hx-request": "true"}


# ---------------------------------------------------------------------------
# Validation regex parity
# ---------------------------------------------------------------------------


def test_identifier_regex_matches_inventory_name_regex() -> None:
    """Drift sentinel: ``_IDENTIFIER_RE`` must agree with inventory ``_NAME_RE``.

    The web form's validation rules and the Pydantic ``DeviceAuth.password_var``
    rules must accept the same set of strings, otherwise an operator
    could stash a secret under an identifier that later refuses to
    validate when wired into the inventory. The two patterns are
    intentionally duplicated (the inventory regex isn't a public API),
    so we pin equality here as a structural test.
    """
    assert _IDENTIFIER_RE.pattern == _NAME_RE.pattern


# ---------------------------------------------------------------------------
# _validate_identifier / _validate_secret_value
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "simple",
        "with-hyphen",
        "with.dot",
        "with_underscore",
        "MixedCASE123",
        "x",        # 1 char — minimum
        "x" * 64,   # 64 chars — maximum
    ],
)
def test_validate_identifier_accepts_canonical_inputs(value: str) -> None:
    """Identifiers that match the documented regex pass through unchanged."""
    cleaned, err = _validate_identifier(value)
    assert err is None
    assert cleaned == value


def test_validate_identifier_strips_surrounding_whitespace() -> None:
    """A pasted identifier with stray whitespace is normalised, not rejected.

    Operators frequently paste from a copy that picked up a trailing
    newline or leading space; rejecting the entire submission would be
    unfriendly when the fix is mechanical.
    """
    cleaned, err = _validate_identifier("  edge-rtr-01  ")
    assert err is None
    assert cleaned == "edge-rtr-01"


@pytest.mark.parametrize(
    ("value", "marker"),
    [
        ("", "required"),                 # empty
        ("   ", "required"),              # whitespace-only collapses to ""
        ("bad space", "invalid"),         # space disallowed
        ("bad/slash", "invalid"),         # / disallowed
        ("bad@char", "invalid"),          # @ disallowed
        ("bad:colon", "invalid"),         # : disallowed
        ("x" * 65, "invalid"),            # too long
    ],
)
def test_validate_identifier_rejects_bad_inputs(value: str, marker: str) -> None:
    """Identifiers that fail the regex (or are empty) carry a useful error.

    The marker is a substring of the documented error message — keeps
    the assertion resilient to future wording tweaks while still
    pinning the right failure category.
    """
    cleaned, err = _validate_identifier(value)
    assert err is not None
    assert marker in err
    # The cleaned (post-strip) value is still returned so the form can
    # echo what the operator typed for correction.
    assert cleaned == value.strip()


def test_validate_secret_value_accepts_normal_input() -> None:
    cleaned, err = _validate_secret_value("hunter2")
    assert err is None
    assert cleaned == "hunter2"


def test_validate_secret_value_preserves_internal_whitespace() -> None:
    """Secrets with leading or trailing whitespace are kept verbatim.

    Silently stripping whitespace from a real password would invalidate
    auth without the operator knowing. We block the empty case below
    but otherwise treat the secret as opaque bytes.
    """
    cleaned, err = _validate_secret_value("  pass with spaces  ")
    assert err is None
    assert cleaned == "  pass with spaces  "


def test_validate_secret_value_rejects_empty() -> None:
    cleaned, err = _validate_secret_value("")
    assert err is not None
    assert "empty" in err
    assert cleaned == ""


def test_validate_secret_value_rejects_oversized() -> None:
    """Anything beyond ``SECRET_VALUE_MAX_LEN`` is a 400 case, not a 413.

    Catches the runaway-paste-from-a-clipboard-manager scenario with a
    friendly application-level error instead of an opaque transport-
    layer "request too large".
    """
    big = "x" * (SECRET_VALUE_MAX_LEN + 1)
    cleaned, err = _validate_secret_value(big)
    assert err is not None
    # Error message names the cap so the operator can see they hit a
    # config limit rather than a proxy / network limit.
    assert str(SECRET_VALUE_MAX_LEN) in err
    # The cleaned value is unchanged; we never trim secrets.
    assert cleaned == big


# ---------------------------------------------------------------------------
# _collect_inventory_references
# ---------------------------------------------------------------------------


def test_collect_inventory_references_aggregates_by_identifier() -> None:
    """Every device's password / enable / jump host reference is collected."""
    refs = _collect_inventory_references(_make_inventory())
    # Identifiers from the standard inventory:
    #   r1.auth.password_var        = "r1-password" (referenced by r1)
    #   r1.auth.enable_password_var = "r1-enable"   (referenced by r1)
    #   r2.auth.password_var        = "r1-password" (referenced by r2 too)
    #   r2.jump_host.password_var   = "bastion-password" (referenced by r2)
    #   r3 — no references at all.
    assert set(refs) == {"r1-password", "r1-enable", "bastion-password"}
    # The duplicated reference to "r1-password" yields two entries, each
    # carrying the role they play.
    assert refs["r1-password"] == [
        {"device": "r1", "role": "password"},
        {"device": "r2", "role": "password"},
    ]
    assert refs["r1-enable"] == [{"device": "r1", "role": "enable"}]
    assert refs["bastion-password"] == [
        {"device": "r2", "role": "jump_host_password"}
    ]


def test_collect_inventory_references_orders_by_device_then_role() -> None:
    """The references list is sorted so HTML and JSON outputs are stable.

    Two devices reference the same identifier, with one of them using
    it twice (password + enable). The expected order is
    ``(device, role)`` ascending, which is what the route promises so
    the JSON projection is deterministic for downstream tooling.
    """
    a = Device(
        name="alpha",
        host="10.0.0.10",
        username="admin",
        device_type="cisco_ios",
        auth=DeviceAuth(password_var="shared", enable_password_var="shared"),
    )
    b = Device(
        name="bravo",
        host="10.0.0.11",
        username="admin",
        device_type="cisco_ios",
        auth=DeviceAuth(password_var="shared"),
    )
    refs = _collect_inventory_references(_make_inventory(devices=(a, b)))
    # Order: alpha-enable < alpha-password < bravo-password.
    assert refs["shared"] == [
        {"device": "alpha", "role": "enable"},
        {"device": "alpha", "role": "password"},
        {"device": "bravo", "role": "password"},
    ]


def test_collect_inventory_references_skips_devices_with_no_credentials() -> None:
    """``None`` (default) credential identifiers don't show up as keys."""
    plain = Device(
        name="plain",
        host="10.0.0.20",
        username="admin",
        device_type="generic",
    )
    refs = _collect_inventory_references(_make_inventory(devices=(plain,)))
    assert refs == {}


def test_collect_inventory_references_empty_inventory_returns_empty_dict() -> None:
    refs = _collect_inventory_references(Inventory(devices=(), groups=()))
    assert refs == {}


# ---------------------------------------------------------------------------
# GET /credentials — JSON projection
# ---------------------------------------------------------------------------


def test_get_credentials_json_default_payload_shape(client: TestClient) -> None:
    """JSON projection carries summary + entries + backend (no flash).

    Three identifiers are referenced from the standard inventory; the
    keyring is empty (autoused fixture starts fresh), so all three
    report status ``missing``.
    """
    r = client.get("/credentials", headers=_JSON)
    assert r.status_code == 200
    data = r.json()

    # Key set is exactly the three documented top-level fields — no
    # ``flash`` (that's HTML-only by design).
    assert set(data) == {"summary", "entries", "backend"}

    assert data["summary"] == {
        "total": 3,
        "present": 0,
        "missing": 3,
        "unknown": 0,
    }
    # Entries are emitted in sorted-identifier order so the JSON is
    # stable across runs and operating systems.
    assert [e["identifier"] for e in data["entries"]] == [
        "bastion-password",
        "r1-enable",
        "r1-password",
    ]
    assert all(e["status"] == "missing" for e in data["entries"])

    # Backend is healthy (the autoused fake keyring fixture installs
    # ``_FakeKeyring`` and never raises).
    assert data["backend"]["error"] is None
    assert data["backend"]["backend"] == "_FakeKeyring"


def test_get_credentials_json_status_flips_to_present_when_keyring_populated(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """Pre-populating the fake keyring flips the relevant entries' status."""
    keyring_backend.store["r1-password"] = "secret"
    data = client.get("/credentials", headers=_JSON).json()
    statuses = {e["identifier"]: e["status"] for e in data["entries"]}
    assert statuses == {
        "r1-password": "present",
        "r1-enable": "missing",
        "bastion-password": "missing",
    }
    assert data["summary"]["present"] == 1
    assert data["summary"]["missing"] == 2
    assert data["summary"]["unknown"] == 0


def test_get_credentials_json_unknown_status_when_backend_fails(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A keyring backend that raises during the per-identifier probe
    surfaces as ``unknown`` plus a populated ``backend.error``.

    This is the "headless Linux with no Secret Service" branch the
    route is documented to handle: the page must remain renderable
    even when the keyring itself is broken.
    """

    def _raise(*_a: object, **_kw: object) -> None:
        raise KeyringError("no Secret Service available")

    monkeypatch.setattr("keyring.get_password", _raise)
    monkeypatch.setattr("keyring.get_keyring", _raise)

    data = client.get("/credentials", headers=_JSON).json()
    assert all(e["status"] == "unknown" for e in data["entries"])
    assert data["summary"]["unknown"] == 3
    assert data["summary"]["present"] == 0
    assert data["summary"]["missing"] == 0
    assert data["backend"]["backend"] is None
    assert "no Secret Service available" in data["backend"]["error"]


def test_get_credentials_json_orphan_keyring_entries_are_not_listed(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """Identifiers stored in the keyring but not referenced from the
    inventory are intentionally not enumerated on the page.

    The route's docstring explains why (no portable list API across
    backends, plus enumeration cost). We pin the behaviour here so a
    future refactor doesn't accidentally start leaking orphans.
    """
    keyring_backend.store["unrelated-orphan"] = "x"
    data = client.get("/credentials", headers=_JSON).json()
    identifiers = {e["identifier"] for e in data["entries"]}
    assert "unrelated-orphan" not in identifiers
    # The three inventory-referenced identifiers are still present.
    assert identifiers == {"r1-password", "r1-enable", "bastion-password"}


def test_get_credentials_json_ignores_msg_query_param(client: TestClient) -> None:
    """``?msg=…`` is the HTML flash signal — it never appears in JSON.

    Defends against a tooling pattern where a ``curl`` consumer
    accidentally inherits the ``?msg=`` from a copy-pasted browser URL
    and gets a confusing extra field in their JSON.
    """
    data = client.get("/credentials?msg=hello", headers=_JSON).json()
    assert "flash" not in data
    # Sanity: the 200/payload structure is unchanged compared to the
    # default-no-msg case.
    assert set(data) == {"summary", "entries", "backend"}


def test_get_credentials_json_empty_inventory_returns_empty_entries(
    tmp_path: Path,
) -> None:
    """An inventory with no devices renders an entirely empty projection."""
    state = _make_state(
        tmp_path=tmp_path,
        inventory=Inventory(devices=(), groups=()),
    )
    with TestClient(create_app(state), follow_redirects=False) as c:
        data = c.get("/credentials", headers=_JSON).json()
        assert data["entries"] == []
        assert data["summary"] == {
            "total": 0,
            "present": 0,
            "missing": 0,
            "unknown": 0,
        }


def test_get_credentials_json_each_entry_has_documented_keys(
    client: TestClient,
) -> None:
    """Every entry surfaces ``identifier``, ``status``, and ``references``."""
    data = client.get("/credentials", headers=_JSON).json()
    assert data["entries"], "fixture inventory should produce entries"
    for entry in data["entries"]:
        assert set(entry) == {"identifier", "status", "references"}
        assert entry["status"] in {"present", "missing", "unknown"}
        # References are non-empty for entries built from inventory refs.
        assert entry["references"], entry
        for ref in entry["references"]:
            assert set(ref) == {"device", "role"}


# ---------------------------------------------------------------------------
# GET /credentials — HTML render
# ---------------------------------------------------------------------------


def test_get_credentials_html_carries_full_chrome(client: TestClient) -> None:
    """A bare HTML GET returns the page — base layout, nav slug, title.

    Asserts on the stable structural anchors only (nav slug, page
    title, form actions, identifier pattern). Chasing every Tailwind
    class would couple the test to incidental styling decisions.
    """
    r = client.get("/credentials")
    assert r.status_code == 200
    body = r.text
    # Active nav highlight uses the slug we register in the route.
    assert 'data-nav="credentials"' in body
    # Page title rendered via the standard ``title`` context key.
    assert "<title>Credentials" in body
    # Form actions point at the documented endpoints.
    assert 'action="/credentials/set"' in body
    assert 'action="/credentials/delete"' in body
    # Identifier input enforces the same regex client-side. We assert
    # on the literal pattern attribute so an inadvertent change to
    # either side of the duplicated rule fails this test loudly.
    assert 'pattern="[A-Za-z0-9_.\\-]{1,64}"' in body


def test_get_credentials_html_renders_inventory_referenced_rows(
    client: TestClient,
) -> None:
    """Each inventory-referenced identifier renders as a row with a status pill."""
    body = client.get("/credentials").text
    for identifier in ("r1-password", "r1-enable", "bastion-password"):
        assert identifier in body
    # All three entries are missing → red status pills.
    assert "status-pill--err" in body
    # Hidden delete-form fields carry the per-row identifier.
    assert 'value="r1-password"' in body
    assert 'value="bastion-password"' in body


def test_get_credentials_html_present_entry_renders_green_pill(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """A pre-populated entry flips its pill from red to green."""
    keyring_backend.store["r1-enable"] = "x"
    body = client.get("/credentials").text
    # At least one present entry → ok pill class appears.
    assert "status-pill--ok" in body
    # The other two are still missing → err pill class still present.
    assert "status-pill--err" in body


def test_get_credentials_html_unknown_status_renders_muted_pill(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing keyring backend renders ``unknown`` rows with the muted pill."""

    def _raise(*_a: object, **_kw: object) -> None:
        raise KeyringError("no D-Bus")

    monkeypatch.setattr("keyring.get_password", _raise)
    monkeypatch.setattr("keyring.get_keyring", _raise)

    body = client.get("/credentials").text
    # All entries unknown → muted pill class only.
    assert "status-pill--muted" in body
    assert "status-pill--ok" not in body
    assert "status-pill--err" not in body


def test_get_credentials_html_empty_inventory_shows_empty_state_copy(
    tmp_path: Path,
) -> None:
    """An inventory with no devices renders the documented empty-state copy."""
    state = _make_state(
        tmp_path=tmp_path,
        inventory=Inventory(devices=(), groups=()),
    )
    with TestClient(create_app(state), follow_redirects=False) as c:
        body = c.get("/credentials").text
        # Pin on a distinctive substring so a minor wording tweak doesn't
        # break the test, but a structural removal would.
        assert "No inventory devices reference any keyring identifiers" in body


def test_get_credentials_html_msg_query_param_renders_ok_flash(
    client: TestClient,
) -> None:
    """A ``?msg=…`` redirect target renders a green flash banner.

    Jinja2 autoescapes the message (so single quotes become ``&#39;``);
    we therefore assert on the unambiguous substrings of the rendered
    text rather than the verbatim source string.
    """
    body = client.get("/credentials?msg=Stored+secret+for+'r1-password'.").text
    assert "Stored secret for" in body
    assert "r1-password" in body
    # Banner uses the ok colour class from the template.
    assert "border-brand-ok/30" in body
    # And not the err palette.
    assert "border-brand-err/30" not in body


def test_get_credentials_html_empty_msg_does_not_render_flash(
    client: TestClient,
) -> None:
    """A ``?msg=`` (empty after strip) URL doesn't render an empty banner."""
    body = client.get("/credentials?msg=").text
    # Neither the ok nor err palette should appear.
    assert "border-brand-ok/30" not in body
    assert "border-brand-err/30" not in body


def test_get_credentials_html_long_msg_query_is_truncated_to_512(
    client: TestClient,
) -> None:
    """A 5000-char ``?msg=`` is clamped to 512 chars in the rendered page.

    Defends against an operator pasting an unbounded URL into the
    address bar — the flash banner is a small visual element, not a
    log viewer. We pick a distinctive 1-char fragment ("Z") so we can
    locate the rendered banner contents unambiguously and count its
    longest contiguous run in the body.
    """
    huge = "Z" * 5000
    body = client.get(f"/credentials?msg={huge}").text
    longest_run = max(
        (len(m) for m in re.findall(r"Z+", body)),
        default=0,
    )
    assert longest_run == 512


def test_get_credentials_html_msg_query_is_html_escaped(
    client: TestClient,
) -> None:
    """A ``?msg=`` payload is HTML-escaped before rendering — no XSS.

    The route accepts arbitrary content in the msg param, then truncates
    and renders. Jinja2's autoescape must escape it; if a future
    refactor disabled autoescape on this template, this test fails.
    """
    body = client.get("/credentials?msg=<script>alert(1)</script>").text
    # The raw payload must NOT appear (which would mean a working <script>).
    assert "<script>alert(1)</script>" not in body
    # The escaped form does appear in the flash banner.
    assert "&lt;script&gt;" in body


def test_get_credentials_html_backend_status_renders_when_healthy(
    client: TestClient,
) -> None:
    """A working keyring backend shows the backend type name in the footer."""
    body = client.get("/credentials").text
    assert "_FakeKeyring" in body
    assert "keyring backend unavailable" not in body


def test_get_credentials_html_backend_status_surfaces_error_when_broken(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing backend renders the err palette + the underlying error string."""

    def _raise(*_a: object, **_kw: object) -> None:
        raise KeyringError("no D-Bus session")

    monkeypatch.setattr("keyring.get_keyring", _raise)
    monkeypatch.setattr("keyring.get_password", _raise)
    body = client.get("/credentials").text
    assert "keyring backend unavailable" in body
    assert "no D-Bus session" in body


def test_get_credentials_html_never_echoes_stored_secret_value(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """A stored secret never round-trips through the rendered HTML.

    Strongest assertion of the write-only contract: pre-populate every
    inventory-referenced identifier with a distinctive sentinel and
    verify none of them appear anywhere on the page (page header,
    entries table, summary, footer, form pre-fills — anywhere).
    """
    sentinel = "DO-NOT-LEAK-THIS-VALUE-12345"
    for identifier in ("r1-password", "r1-enable", "bastion-password"):
        keyring_backend.store[identifier] = sentinel
    body = client.get("/credentials").text
    assert sentinel not in body


# ---------------------------------------------------------------------------
# POST /credentials/set — happy paths
# ---------------------------------------------------------------------------


def test_post_credentials_set_form_redirects_with_success_flash(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """A plain HTML form submit returns 303 → /credentials?msg=…."""
    r = client.post(
        "/credentials/set",
        data={"identifier": "edge-rtr-01-password", "value": "hunter2"},
    )
    assert r.status_code == 303
    location = unquote(r.headers["location"])
    # The flash query param uses the documented success message.
    assert location.startswith("/credentials?msg=")
    assert "Stored secret for 'edge-rtr-01-password'." in location

    # The keyring received the value verbatim under the cleaned id.
    assert keyring_backend.store == {"edge-rtr-01-password": "hunter2"}


def test_post_credentials_set_form_strips_identifier_whitespace(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """A pasted identifier with stray whitespace is normalised before storage."""
    client.post(
        "/credentials/set",
        data={"identifier": "  edge-rtr-01  ", "value": "x"},
    )
    # Only the trimmed key exists — no padded variant slipped through.
    assert "edge-rtr-01" in keyring_backend.store
    assert "  edge-rtr-01  " not in keyring_backend.store


def test_post_credentials_set_form_preserves_internal_secret_whitespace(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """The secret value is stored verbatim — leading/trailing spaces preserved.

    Mirror of ``_validate_secret_value``'s contract at the integration
    layer: a real password might have padding by accident or by design,
    and we must not silently mutate it.
    """
    client.post(
        "/credentials/set",
        data={"identifier": "id1", "value": "  pad  "},
    )
    assert keyring_backend.store == {"id1": "  pad  "}


def test_post_credentials_set_htmx_returns_hx_redirect(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """HTMX submits get an ``HX-Redirect`` header, not a 303 redirect.

    HTMX 1.x reads the ``HX-Redirect`` header off any 200 response and
    triggers a full-page navigation client-side. We never include a
    body because HTMX won't read it.
    """
    r = client.post(
        "/credentials/set",
        data={"identifier": "id1", "value": "v"},
        headers=_HTMX,
    )
    assert r.status_code == 200
    # Body intentionally empty — HTMX never reads it when the redirect
    # header is present, and serving the page would just cost bytes.
    assert r.text == ""
    target = unquote(r.headers["HX-Redirect"])
    assert target.startswith("/credentials?msg=")
    assert "Stored secret for 'id1'." in target
    assert keyring_backend.store == {"id1": "v"}


def test_post_credentials_set_overwrites_existing_entry(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """A repeat set under the same identifier replaces the value (no rotate path).

    The route's docstring promises atomic overwrite; we verify the
    second submission replaces the first rather than appending or
    erroring out. The flash text doesn't differ between create and
    rotate — both are "stored".
    """
    keyring_backend.store["rotate-me"] = "old"
    client.post(
        "/credentials/set",
        data={"identifier": "rotate-me", "value": "new"},
    )
    assert keyring_backend.store["rotate-me"] == "new"


def test_post_credentials_set_then_get_renders_success_flash(
    client: TestClient,
) -> None:
    """End-to-end: set succeeds → following the redirect renders the green banner."""
    r = client.post(
        "/credentials/set",
        data={"identifier": "edge-rtr", "value": "v"},
    )
    assert r.status_code == 303
    # Manually follow the redirect (the client fixture has
    # ``follow_redirects=False`` and other tests rely on that).
    r2 = client.get(r.headers["location"])
    assert r2.status_code == 200
    body = r2.text
    # Jinja autoescape converts the apostrophes; assert on the safe parts.
    assert "Stored secret for" in body
    assert "edge-rtr" in body
    assert "border-brand-ok/30" in body


# ---------------------------------------------------------------------------
# POST /credentials/set — validation errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("identifier", "value", "marker"),
    [
        ("", "v", "required"),
        ("   ", "v", "required"),
        ("bad space", "v", "invalid"),
        ("bad/slash", "v", "invalid"),
        ("x" * 65, "v", "invalid"),
        ("ok-id", "", "empty"),
        ("ok-id", "x" * (SECRET_VALUE_MAX_LEN + 1), str(SECRET_VALUE_MAX_LEN)),
    ],
)
def test_post_credentials_set_validation_errors_return_html_with_flash(
    client: TestClient,
    keyring_backend: _FakeKeyring,
    identifier: str,
    value: str,
    marker: str,
) -> None:
    """Validation failure → 200 + page re-render with err flash.

    Status stays at 200 so the HTMX swap fires by default (HTMX 1.x
    ignores 4xx/5xx unless explicitly opted in). The marker is a
    substring of the documented error message, picked to keep the
    assertion resilient to wording tweaks.
    """
    r = client.post(
        "/credentials/set",
        data={"identifier": identifier, "value": value},
    )
    assert r.status_code == 200
    body = r.text
    # The err palette renders.
    assert "border-brand-err/30" in body
    # The error message includes the marker.
    assert marker in body
    # Nothing was stored.
    assert keyring_backend.store == {}


def test_post_credentials_set_validation_error_preserves_typed_identifier(
    client: TestClient,
) -> None:
    """The form re-renders with the typed (cleaned) identifier in place.

    Re-typing a long identifier just to fix a value-side error is
    avoidable friction; preserving it shaves a step off the recovery
    flow.
    """
    r = client.post(
        "/credentials/set",
        data={"identifier": "edge-rtr-01", "value": ""},  # empty value → err
    )
    assert r.status_code == 200
    # The identifier input is pre-filled with what they typed.
    assert 'value="edge-rtr-01"' in r.text


def test_post_credentials_set_validation_error_never_echoes_secret_value(
    client: TestClient,
) -> None:
    """The secret value is never templated back into the response, even on error.

    The route deliberately drops the value reference inside the
    ``finally`` block of ``credentials_set`` and the error renderer
    only takes the cleaned identifier. We pin the contract end-to-end
    here using a distinctive sentinel.
    """
    sentinel = "DO-NOT-LEAK-THIS-VALUE-12345"
    r = client.post(
        "/credentials/set",
        data={"identifier": "bad space", "value": sentinel},  # invalid id
    )
    assert sentinel not in r.text


def test_post_credentials_set_validation_error_escapes_identifier_in_form(
    client: TestClient,
) -> None:
    """An identifier with HTML special chars is escaped on re-render — no XSS.

    Defence in depth: the regex blocks ``<`` / ``>`` etc. anyway, so a
    real submission echoed back has already failed validation. But an
    autoescape regression in the template would let an attacker land a
    script through the form re-fill, so we pin the escape behaviour.
    """
    r = client.post(
        "/credentials/set",
        data={"identifier": "<script>alert(1)</script>", "value": "v"},
    )
    assert r.status_code == 200
    body = r.text
    # The literal payload must NOT appear unescaped.
    assert "<script>alert(1)</script>" not in body
    # The escaped form does appear in the form's value attribute.
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body


def test_post_credentials_set_validation_error_returns_400_for_json(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """JSON callers get a 400 with the documented ``{error, identifier}`` shape."""
    r = client.post(
        "/credentials/set",
        data={"identifier": "bad space", "value": "v"},
        headers=_JSON,
    )
    assert r.status_code == 400
    payload = r.json()
    assert "invalid" in payload["error"]
    # Identifier echoes back so a scripted client can correlate the
    # failure with the request without re-parsing form data.
    assert payload["identifier"] == "bad space"
    assert keyring_backend.store == {}


def test_post_credentials_set_missing_form_fields_render_in_page_error(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """Missing form fields fall through to our validator, not a framework 422.

    The route declares ``Form("")`` (default empty) on both fields so a
    submission that omits one of them defaults the missing field to ``""``
    and our ``_validate_*`` helpers reject it with the same friendly
    in-page error path as the rest of the validation suite. The
    alternative — a 422 from the framework — would force a JSON error
    response on a browser submission, which is jarring UX.
    """
    # No identifier → defaults to "" → validator yields "required".
    r = client.post("/credentials/set", data={"value": "v"})
    assert r.status_code == 200
    assert "border-brand-err/30" in r.text
    assert "required" in r.text
    # No value → defaults to "" → validator yields "empty".
    r = client.post("/credentials/set", data={"identifier": "ok"})
    assert r.status_code == 200
    assert "border-brand-err/30" in r.text
    assert "empty" in r.text
    # Neither path touched the keyring.
    assert keyring_backend.store == {}


def test_post_credentials_set_missing_form_fields_return_400_for_json(
    client: TestClient,
) -> None:
    """JSON callers see the documented 400 (validation) for missing fields."""
    r = client.post(
        "/credentials/set",
        data={"value": "v"},
        headers=_JSON,
    )
    assert r.status_code == 400
    assert "required" in r.json()["error"]

    r = client.post(
        "/credentials/set",
        data={"identifier": "ok"},
        headers=_JSON,
    )
    assert r.status_code == 400
    assert "empty" in r.json()["error"]


# ---------------------------------------------------------------------------
# POST /credentials/set — backend errors
# ---------------------------------------------------------------------------


def test_post_credentials_set_keyring_backend_failure_renders_html_err_flash(
    client: TestClient,
    keyring_backend: _FakeKeyring,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A keyring backend explosion surfaces in the page's err flash, status 200."""

    def _raise(*_a: object, **_kw: object) -> None:
        raise KeyringError("write failed: ENOENT")

    monkeypatch.setattr("keyring.set_password", _raise)

    r = client.post(
        "/credentials/set",
        data={"identifier": "ok-id", "value": "v"},
    )
    assert r.status_code == 200
    body = r.text
    assert "border-brand-err/30" in body
    # The wrapped AuthenticationError carries the underlying message
    # so the operator can see *why* the keyring rejected the write.
    assert "write failed: ENOENT" in body
    # Storage was not touched.
    assert keyring_backend.store == {}


def test_post_credentials_set_keyring_backend_failure_returns_500_for_json(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """JSON callers see 500 (not 400) so backend failures are distinguishable
    from validation failures in scripted tooling."""

    def _raise(*_a: object, **_kw: object) -> None:
        raise KeyringError("write failed: ENOENT")

    monkeypatch.setattr("keyring.set_password", _raise)

    r = client.post(
        "/credentials/set",
        data={"identifier": "ok-id", "value": "v"},
        headers=_JSON,
    )
    assert r.status_code == 500
    payload = r.json()
    assert "write failed: ENOENT" in payload["error"]
    assert payload["identifier"] == "ok-id"


# ---------------------------------------------------------------------------
# POST /credentials/delete — happy paths
# ---------------------------------------------------------------------------


def test_post_credentials_delete_existing_entry_redirects_with_success(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """Deleting an existing entry removes it and reports success."""
    keyring_backend.store["bye"] = "x"
    r = client.post("/credentials/delete", data={"identifier": "bye"})
    assert r.status_code == 303
    location = unquote(r.headers["location"])
    assert location.startswith("/credentials?msg=")
    assert "Deleted secret for 'bye'." in location
    # Storage is now empty — the delete actually happened.
    assert "bye" not in keyring_backend.store


def test_post_credentials_delete_missing_entry_is_idempotent(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """Deleting an absent entry is a soft success ("nothing to delete").

    The operator's intent ("ensure this is gone") is honoured without
    forcing them to refresh first. Mirrors ``terminalhack creds delete``
    on the CLI side.
    """
    r = client.post("/credentials/delete", data={"identifier": "ghost"})
    assert r.status_code == 303
    location = unquote(r.headers["location"])
    assert "ghost" in location
    assert "nothing to delete" in location
    # Store stayed empty.
    assert keyring_backend.store == {}


def test_post_credentials_delete_htmx_returns_hx_redirect(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """HTMX delete submissions get the same HX-Redirect response shape as set."""
    keyring_backend.store["bye"] = "x"
    r = client.post(
        "/credentials/delete",
        data={"identifier": "bye"},
        headers=_HTMX,
    )
    assert r.status_code == 200
    assert r.text == ""
    target = unquote(r.headers["HX-Redirect"])
    assert target.startswith("/credentials?msg=")
    assert "Deleted secret for 'bye'." in target
    assert "bye" not in keyring_backend.store


def test_post_credentials_delete_then_get_renders_success_flash(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """End-to-end: delete succeeds → following the redirect shows the banner."""
    keyring_backend.store["bye"] = "x"
    r = client.post("/credentials/delete", data={"identifier": "bye"})
    assert r.status_code == 303
    r2 = client.get(r.headers["location"])
    assert r2.status_code == 200
    body = r2.text
    # Jinja autoescape converts the apostrophes; assert on the safe parts.
    assert "Deleted secret for" in body
    assert "bye" in body
    assert "border-brand-ok/30" in body


# ---------------------------------------------------------------------------
# POST /credentials/delete — validation and backend errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "identifier",
    ["", "   ", "bad space", "bad/slash", "x" * 65],
)
def test_post_credentials_delete_validation_errors_return_html_with_flash(
    client: TestClient,
    keyring_backend: _FakeKeyring,
    identifier: str,
) -> None:
    """Same identifier validation rules as /set; failure re-renders in place."""
    r = client.post("/credentials/delete", data={"identifier": identifier})
    assert r.status_code == 200
    assert "border-brand-err/30" in r.text
    # No keyring side effects from a rejected delete.
    assert keyring_backend.store == {}


def test_post_credentials_delete_validation_error_returns_400_for_json(
    client: TestClient,
) -> None:
    """JSON callers get the same 400 + payload shape as /set."""
    r = client.post(
        "/credentials/delete",
        data={"identifier": "bad space"},
        headers=_JSON,
    )
    assert r.status_code == 400
    payload = r.json()
    assert "invalid" in payload["error"]
    assert payload["identifier"] == "bad space"


def test_post_credentials_delete_keyring_backend_failure_renders_err_flash(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A keyring failure during delete surfaces in the page's err flash, status 200."""

    def _raise(*_a: object, **_kw: object) -> None:
        raise KeyringError("delete failed: permission denied")

    # ``delete_secret`` calls ``get_password`` first, so making *that*
    # raise is the cleanest way to exercise the wrapping path. Either
    # entry point works; this one keeps the test independent of the
    # internal ordering of the helper.
    monkeypatch.setattr("keyring.get_password", _raise)

    r = client.post("/credentials/delete", data={"identifier": "ok-id"})
    assert r.status_code == 200
    body = r.text
    assert "border-brand-err/30" in body
    assert "delete failed: permission denied" in body


def test_post_credentials_delete_keyring_backend_failure_returns_500_for_json(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """JSON callers see a 500 on backend failure (not a 400)."""

    def _raise(*_a: object, **_kw: object) -> None:
        raise KeyringError("delete failed: permission denied")

    monkeypatch.setattr("keyring.get_password", _raise)

    r = client.post(
        "/credentials/delete",
        data={"identifier": "ok-id"},
        headers=_JSON,
    )
    assert r.status_code == 500
    payload = r.json()
    assert "delete failed: permission denied" in payload["error"]
    assert payload["identifier"] == "ok-id"


def test_post_credentials_delete_missing_form_field_renders_in_page_error(
    client: TestClient, keyring_backend: _FakeKeyring
) -> None:
    """A missing identifier field falls through to our validator (200 + flash).

    Same UX rationale as ``credentials_set``: ``Form("")`` lets the
    submission reach the validator so the operator sees a friendly
    "identifier is required" banner instead of a bare 422 JSON body.
    """
    r = client.post("/credentials/delete", data={})
    assert r.status_code == 200
    assert "border-brand-err/30" in r.text
    assert "required" in r.text
    assert keyring_backend.store == {}


def test_post_credentials_delete_missing_form_field_returns_400_for_json(
    client: TestClient,
) -> None:
    """JSON callers see a documented 400 for the missing-identifier case."""
    r = client.post("/credentials/delete", data={}, headers=_JSON)
    assert r.status_code == 400
    assert "required" in r.json()["error"]


# ---------------------------------------------------------------------------
# Auth gating — same contract as the diff and guardrails routes
# ---------------------------------------------------------------------------


def test_credentials_routes_require_auth_when_token_set(tmp_path: Path) -> None:
    """All three credentials endpoints respect the bearer-token wrapper.

    HTML callers redirect to ``/auth/login?next=…`` (303); JSON callers
    see a 401. Mirrors the contract proven for ``/inventory``,
    ``/diff``, and ``/guardrails``.
    """
    state = _make_state(tmp_path=tmp_path, token="s3cret")
    with TestClient(create_app(state), follow_redirects=False) as c:

        # GET /credentials -----------------------------------------------
        r = c.get("/credentials", headers=_JSON)
        assert r.status_code == 401
        r = c.get("/credentials")
        assert r.status_code == 303
        assert r.headers["location"].startswith("/auth/login?next=")

        # POST /credentials/set ------------------------------------------
        r = c.post(
            "/credentials/set",
            data={"identifier": "id", "value": "v"},
            headers=_JSON,
        )
        assert r.status_code == 401
        r = c.post(
            "/credentials/set",
            data={"identifier": "id", "value": "v"},
        )
        assert r.status_code == 303
        assert r.headers["location"].startswith("/auth/login?next=")

        # POST /credentials/delete ---------------------------------------
        r = c.post(
            "/credentials/delete",
            data={"identifier": "id"},
            headers=_JSON,
        )
        assert r.status_code == 401
        r = c.post(
            "/credentials/delete",
            data={"identifier": "id"},
        )
        assert r.status_code == 303
        assert r.headers["location"].startswith("/auth/login?next=")


def test_credentials_routes_unblock_with_valid_bearer_token(
    tmp_path: Path, keyring_backend: _FakeKeyring
) -> None:
    """A correct bearer token lets every endpoint through and side effects fire."""
    state = _make_state(tmp_path=tmp_path, token="s3cret")
    with TestClient(create_app(state), follow_redirects=False) as c:
        auth = {"authorization": "Bearer s3cret"}

        # GET /credentials JSON renders cleanly.
        r = c.get("/credentials", headers={**_JSON, **auth})
        assert r.status_code == 200
        assert "summary" in r.json()

        # POST /credentials/set actually writes to the (fake) keyring.
        r = c.post(
            "/credentials/set",
            data={"identifier": "id", "value": "v"},
            headers=auth,
        )
        assert r.status_code == 303
        assert keyring_backend.store == {"id": "v"}

        # POST /credentials/delete removes it again.
        r = c.post(
            "/credentials/delete",
            data={"identifier": "id"},
            headers=auth,
        )
        assert r.status_code == 303
        assert keyring_backend.store == {}
