"""Inventory listing/detail routes.

Two URLs ship today, each speaking both HTML and JSON via content
negotiation (the shared :func:`respond` helper):

* ``GET /inventory``           — overview of every device + group + tag.
* ``GET /inventory/{name}``    — single-device detail page.

Design notes
------------
* The read routes are views onto :class:`AppState.inventory`; the editor
  routes are the only mutating surface. They write only the startup-selected
  inventory file, validate through the loader before replacing it, and refresh
  ``app.state.terminalhack`` with a new :class:`AppState` instance.
* JSON shapes are tailored to be useful from ``curl``/Ansible-style
  scripts: every device/group exposes the same fields the HTML page
  shows, and the IDs match what other endpoints (``/sessions``,
  ``/diff``) will eventually consume.
* Authentication-related fields (``password_var``, ``key_path``) are
  surfaced because they are *identifiers*, not secrets. The actual
  passwords live in the OS keyring and are never reachable through the
  web layer; the Credentials page handles set/delete separately.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from typing import Any, get_args
from urllib.parse import quote

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import JSONResponse, RedirectResponse, Response

from terminalhack.errors import InventoryError
from terminalhack.inventory import Device, DeviceType, Group, Inventory, JumpHostMode
from terminalhack.inventory.writer import (
    MAX_YAML_BYTES,
    InventorySaveResult,
    load_inventory_document,
    save_inventory_text,
    upsert_defaults,
    upsert_device,
    upsert_group,
)
from terminalhack.web.deps import require_auth
from terminalhack.web.routes._helpers import respond, wants_json
from terminalhack.web.state import AppState

router = APIRouter(tags=["inventory"])

_DEVICE_TYPES = tuple(str(v) for v in get_args(DeviceType))
_JUMP_HOST_MODES = tuple(str(v) for v in get_args(JumpHostMode))


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------


def _device_to_dict(device: Device, *, group_names: list[str]) -> dict[str, Any]:
    """Stable, JSON-friendly representation of a :class:`Device`.

    ``group_names`` is passed in instead of computed here so the caller
    can build the device-name → groups index once and share it across
    the entire response (O(devices·groups) → O(devices+groups)).
    """
    return {
        "name": device.name,
        "host": device.host,
        "port": device.port,
        "username": device.username,
        "device_type": device.device_type,
        "tags": list(device.tags),
        "groups": group_names,
        "auth": {
            "use_agent": device.auth.use_agent,
            "key_path": device.auth.key_path,
            "password_var": device.auth.password_var,
            "password": device.auth.password,
            "enable_password_var": device.auth.enable_password_var,
        },
        "jump_host": (
            None
            if device.jump_host is None
            else {
                "host": device.jump_host.host,
                "port": device.jump_host.port,
                "username": device.jump_host.username,
                "mode": device.jump_host.mode,
                "key_path": device.jump_host.key_path,
                "password_var": device.jump_host.password_var,
                "password": device.jump_host.password,
                "edge_port": device.jump_host.edge_port,
                "shell_command": device.jump_host.shell_command,
                "terminal_setup_command": device.jump_host.terminal_setup_command,
            }
        ),
        # Vars are user-defined; we emit them as-is. They are already
        # validated as a plain dict by Pydantic so JSON encoding is safe.
        "vars": dict(device.vars),
    }


def _group_to_dict(group: Group) -> dict[str, Any]:
    """JSON shape for a :class:`Group`. Only references devices by name."""
    return {
        "name": group.name,
        "device_count": len(group.devices),
        "device_names": [d.name for d in group.devices],
        "vars": dict(group.vars),
    }


def _build_membership_index(inventory: Inventory) -> dict[str, list[str]]:
    """Map every device name → sorted list of group names it belongs to.

    The reverse index is built once per request rather than recomputed
    inside the inner loop. Sorting keeps the JSON deterministic so
    ``curl ... | diff`` is meaningful between calls.
    """
    membership: dict[str, list[str]] = defaultdict(list)
    for group in inventory.groups:
        for device in group.devices:
            membership[device.name].append(group.name)
    for name in membership:
        membership[name].sort()
    return membership


def _collect_all_tags(inventory: Inventory) -> list[str]:
    """Sorted, deduplicated tag list across the whole inventory."""
    tags: set[str] = set()
    for d in inventory.devices:
        tags.update(d.tags)
    return sorted(tags)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get("/inventory", response_class=Response)
async def inventory_index(
    request: Request,
    state: AppState = Depends(require_auth),
) -> Response:
    """Render the inventory overview (devices + groups + stats).

    The same handler serves HTML and JSON depending on the ``Accept``
    header (or a ``.json`` URL suffix); see :func:`wants_json` in
    ``_helpers.py`` for the negotiation rules.
    """
    inv = state.inventory
    membership = _build_membership_index(inv)
    devices = [
        _device_to_dict(d, group_names=membership.get(d.name, []))
        for d in inv.devices
    ]
    groups = [_group_to_dict(g) for g in inv.groups]
    tags = _collect_all_tags(inv)

    stats = {
        "device_count": len(devices),
        "group_count": len(groups),
        "tag_count": len(tags),
        "inventory_path": str(state.inventory_path),
    }
    flash = _flash_from_query(request)

    json_payload = {
        "stats": stats,
        "devices": devices,
        "groups": groups,
        "tags": tags,
    }

    return respond(
        request,
        template="inventory.html",
        nav="inventory",
        title="Inventory",
        html_context={
            "stats": stats,
            "devices": devices,
            "groups": groups,
            "tags": tags,
            "flash": flash,
        },
        json_payload=json_payload,
    )


@router.get("/inventory/edit", response_class=Response)
async def inventory_edit(
    request: Request,
    state: AppState = Depends(require_auth),
) -> Response:
    """Render the structured inventory editor for the loaded YAML file."""
    return _render_editor(request, state)


@router.get("/inventory/export", response_class=Response)
async def inventory_export(
    state: AppState = Depends(require_auth),
) -> Response:
    """Download the currently loaded inventory YAML file."""
    try:
        content = state.inventory_path.read_bytes()
    except OSError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"cannot read inventory: {exc}",
        ) from exc

    filename = _safe_download_filename(state.inventory_path.name)
    return Response(
        content,
        media_type="application/x-yaml; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/inventory/import")
async def inventory_import(
    request: Request,
    file: UploadFile = File(...),
    state: AppState = Depends(require_auth),
) -> Response:
    """Import a YAML inventory file after validation and backup."""
    filename = file.filename or ""
    if filename and not filename.lower().endswith((".yaml", ".yml")):
        return _editor_error(
            request,
            state,
            "inventory import must be a .yaml or .yml file",
            json_status=400,
        )

    try:
        content = await file.read(MAX_YAML_BYTES + 1)
    finally:
        await file.close()

    if len(content) > MAX_YAML_BYTES:
        return _editor_error(
            request,
            state,
            f"inventory import exceeds {MAX_YAML_BYTES} bytes",
            json_status=400,
        )

    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return _editor_error(
            request,
            state,
            "inventory import must be valid UTF-8 YAML",
            json_status=400,
        )

    try:
        result = save_inventory_text(state.inventory_path, text)
    except InventoryError as exc:
        return _editor_error(request, state, str(exc), json_status=400)

    _refresh_inventory_state(request, state, result)
    return _success_redirect(request, "Imported inventory YAML.")


@router.post("/inventory/defaults")
async def inventory_update_defaults(
    request: Request,
    port: str = Form(""),
    username: str = Form(""),
    device_type: str = Form(""),
    auth_use_agent: str = Form(""),
    auth_key_path: str = Form(""),
    auth_password_var: str = Form(""),
    auth_password: str = Form(""),
    auth_enable_password_var: str = Form(""),
    jump_host_host: str = Form(""),
    jump_host_port: str = Form(""),
    jump_host_username: str = Form(""),
    jump_host_mode: str = Form(""),
    jump_host_key_path: str = Form(""),
    jump_host_password_var: str = Form(""),
    jump_host_password: str = Form(""),
    jump_host_edge_port: str = Form(""),
    jump_host_shell_command: str = Form(""),
    jump_host_terminal_setup_command: str = Form(""),
    state: AppState = Depends(require_auth),
) -> Response:
    """Update top-level inventory defaults."""
    try:
        patch = _defaults_patch(
            port=port,
            username=username,
            device_type=device_type,
            auth_use_agent=auth_use_agent,
            auth_key_path=auth_key_path,
            auth_password_var=auth_password_var,
            auth_password=auth_password,
            auth_enable_password_var=auth_enable_password_var,
            jump_host_host=jump_host_host,
            jump_host_port=jump_host_port,
            jump_host_username=jump_host_username,
            jump_host_mode=jump_host_mode,
            jump_host_key_path=jump_host_key_path,
            jump_host_password_var=jump_host_password_var,
            jump_host_password=jump_host_password,
            jump_host_edge_port=jump_host_edge_port,
            jump_host_shell_command=jump_host_shell_command,
            jump_host_terminal_setup_command=jump_host_terminal_setup_command,
        )
        result = upsert_defaults(state.inventory_path, patch)
    except InventoryError as exc:
        return _editor_error(request, state, str(exc), json_status=400)

    _refresh_inventory_state(request, state, result)
    return _success_redirect(request, "Updated inventory defaults.")


@router.post("/inventory/groups")
async def inventory_update_group(
    request: Request,
    name: str = Form(""),
    children: str = Form(""),
    vars_text: str = Form(""),
    device_type: str = Form(""),
    port: str = Form(""),
    username: str = Form(""),
    auth_use_agent: str = Form(""),
    auth_key_path: str = Form(""),
    auth_password_var: str = Form(""),
    auth_password: str = Form(""),
    auth_enable_password_var: str = Form(""),
    jump_host_host: str = Form(""),
    jump_host_port: str = Form(""),
    jump_host_username: str = Form(""),
    jump_host_mode: str = Form(""),
    jump_host_key_path: str = Form(""),
    jump_host_password_var: str = Form(""),
    jump_host_password: str = Form(""),
    jump_host_edge_port: str = Form(""),
    jump_host_shell_command: str = Form(""),
    jump_host_terminal_setup_command: str = Form(""),
    state: AppState = Depends(require_auth),
) -> Response:
    """Create or update a group definition."""
    group_name = name.strip()
    if not group_name:
        return _editor_error(request, state, "group name is required", json_status=400)

    try:
        group_patch = _group_patch(
            children=children,
            vars_text=vars_text,
            device_type=device_type,
            port=port,
            username=username,
            auth_use_agent=auth_use_agent,
            auth_key_path=auth_key_path,
            auth_password_var=auth_password_var,
            auth_password=auth_password,
            auth_enable_password_var=auth_enable_password_var,
            jump_host_host=jump_host_host,
            jump_host_port=jump_host_port,
            jump_host_username=jump_host_username,
            jump_host_mode=jump_host_mode,
            jump_host_key_path=jump_host_key_path,
            jump_host_password_var=jump_host_password_var,
            jump_host_password=jump_host_password,
            jump_host_edge_port=jump_host_edge_port,
            jump_host_shell_command=jump_host_shell_command,
            jump_host_terminal_setup_command=jump_host_terminal_setup_command,
        )
        result = upsert_group(state.inventory_path, group_name, group_patch)
    except InventoryError as exc:
        return _editor_error(request, state, str(exc), json_status=400)

    _refresh_inventory_state(request, state, result)
    return _success_redirect(request, f"Saved group '{group_name}'.")


@router.post("/inventory/devices")
async def inventory_update_device(
    request: Request,
    group: str = Form(""),
    name: str = Form(""),
    host: str = Form(""),
    port: str = Form(""),
    username: str = Form(""),
    device_type: str = Form(""),
    tags: str = Form(""),
    vars_text: str = Form(""),
    auth_use_agent: str = Form(""),
    auth_key_path: str = Form(""),
    auth_password_var: str = Form(""),
    auth_password: str = Form(""),
    auth_enable_password_var: str = Form(""),
    jump_host_host: str = Form(""),
    jump_host_port: str = Form(""),
    jump_host_username: str = Form(""),
    jump_host_mode: str = Form(""),
    jump_host_key_path: str = Form(""),
    jump_host_password_var: str = Form(""),
    jump_host_password: str = Form(""),
    jump_host_edge_port: str = Form(""),
    jump_host_shell_command: str = Form(""),
    jump_host_terminal_setup_command: str = Form(""),
    state: AppState = Depends(require_auth),
) -> Response:
    """Create or update a device in a selected group."""
    group_name = group.strip()
    device_name = name.strip()
    if not group_name:
        return _editor_error(request, state, "group is required", json_status=400)
    if not device_name:
        return _editor_error(request, state, "device name is required", json_status=400)

    try:
        device_patch = _device_patch(
            host=host,
            port=port,
            username=username,
            device_type=device_type,
            tags=tags,
            vars_text=vars_text,
            auth_use_agent=auth_use_agent,
            auth_key_path=auth_key_path,
            auth_password_var=auth_password_var,
            auth_password=auth_password,
            auth_enable_password_var=auth_enable_password_var,
            jump_host_host=jump_host_host,
            jump_host_port=jump_host_port,
            jump_host_username=jump_host_username,
            jump_host_mode=jump_host_mode,
            jump_host_key_path=jump_host_key_path,
            jump_host_password_var=jump_host_password_var,
            jump_host_password=jump_host_password,
            jump_host_edge_port=jump_host_edge_port,
            jump_host_shell_command=jump_host_shell_command,
            jump_host_terminal_setup_command=jump_host_terminal_setup_command,
        )
        result = upsert_device(state.inventory_path, group_name, device_name, device_patch)
    except InventoryError as exc:
        return _editor_error(request, state, str(exc), json_status=400)

    _refresh_inventory_state(request, state, result)
    return _success_redirect(request, f"Saved device '{device_name}'.")


@router.get("/inventory/{name}", response_class=Response)
async def inventory_device(
    request: Request,
    name: str,
    state: AppState = Depends(require_auth),
) -> Response:
    """Render the per-device detail page.

    A 404 is raised through FastAPI's standard exception so the central
    handler in :mod:`terminalhack.web.app` decides whether to render the
    HTML error page or a JSON ``{"error": ...}`` body — keeping the
    response shape consistent with the rest of the site.
    """
    try:
        device = state.inventory.device(name)
    except KeyError as exc:
        raise HTTPException(
            status_code=404,
            detail=f"unknown device {name!r}",
        ) from exc

    membership = _build_membership_index(state.inventory)
    payload = _device_to_dict(device, group_names=membership.get(device.name, []))

    return respond(
        request,
        template="inventory_device.html",
        nav="inventory",
        title=f"Inventory · {device.name}",
        html_context={"device": payload},
        json_payload=payload,
    )


# ---------------------------------------------------------------------------
# Editor helpers
# ---------------------------------------------------------------------------


def _editor_payload(state: AppState) -> dict[str, Any]:
    raw = load_inventory_document(state.inventory_path)
    raw_groups = raw.get("groups", {})
    assert isinstance(raw_groups, dict)

    groups: list[dict[str, Any]] = []
    devices_by_group: list[dict[str, Any]] = []
    for name, spec in raw_groups.items():
        if not isinstance(spec, dict):
            continue
        devices = spec.get("devices") or []
        if not isinstance(devices, list):
            devices = []
        groups.append(
            {
                "name": name,
                "children": spec.get("children") or [],
                "vars": spec.get("vars") or {},
                "auth": spec.get("auth") or {},
                "jump_host": spec.get("jump_host") or {},
                "device_count": len(devices),
            }
        )
        devices_by_group.append({"name": name, "devices": devices})

    return {
        "inventory_path": str(state.inventory_path),
        "defaults": raw.get("defaults") or {},
        "groups": groups,
        "devices_by_group": devices_by_group,
        "device_types": list(_DEVICE_TYPES),
        "jump_host_modes": list(_JUMP_HOST_MODES),
    }


def _render_editor(
    request: Request,
    state: AppState,
    *,
    flash: dict[str, str] | None = None,
    status_code: int = 200,
) -> Response:
    payload = _editor_payload(state)
    if flash is None:
        flash = _flash_from_query(request)
    return respond(
        request,
        template="inventory_edit.html",
        nav="inventory",
        title="Inventory · Edit",
        html_context={**payload, "flash": flash},
        json_payload=payload,
        status_code=status_code,
    )


def _refresh_inventory_state(
    request: Request,
    state: AppState,
    result: InventorySaveResult,
) -> None:
    request.app.state.terminalhack = replace(state, inventory=result.inventory)


def _success_redirect(request: Request, message: str) -> Response:
    target = f"/inventory?msg={quote(message)}"
    if _is_htmx(request):
        return Response(
            status_code=status.HTTP_200_OK,
            headers={"HX-Redirect": target},
        )
    return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)


def _editor_error(
    request: Request,
    state: AppState,
    detail: str,
    *,
    json_status: int,
) -> Response:
    if wants_json(request):
        return JSONResponse({"error": detail}, status_code=json_status)
    return _render_editor(
        request,
        state,
        flash={"level": "err", "message": detail},
        status_code=status.HTTP_200_OK,
    )


def _flash_from_query(request: Request) -> dict[str, str] | None:
    msg = (request.query_params.get("msg") or "").strip()
    if not msg:
        return None
    return {"level": "ok", "message": msg[:512]}


def _is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request", "").lower() == "true"


def _safe_download_filename(filename: str) -> str:
    safe = "".join(
        char if char.isalnum() or char in {"-", "_", "."} else "_"
        for char in filename
    ).strip("._")
    return safe or "inventory.yaml"


def _defaults_patch(
    *,
    port: str,
    username: str,
    device_type: str,
    auth_use_agent: str,
    auth_key_path: str,
    auth_password_var: str,
    auth_password: str,
    auth_enable_password_var: str,
    jump_host_host: str,
    jump_host_port: str,
    jump_host_username: str,
    jump_host_mode: str,
    jump_host_key_path: str,
    jump_host_password_var: str,
    jump_host_password: str,
    jump_host_edge_port: str,
    jump_host_shell_command: str,
    jump_host_terminal_setup_command: str,
) -> dict[str, Any]:
    patch: dict[str, Any] = {}
    _put_optional_int(patch, "port", port)
    _put_optional(patch, "username", username)
    _put_optional_device_type(patch, "device_type", device_type)
    _put_nested_auth(
        patch,
        use_agent=auth_use_agent,
        key_path=auth_key_path,
        password_var=auth_password_var,
        password=auth_password,
        enable_password_var=auth_enable_password_var,
    )
    _put_nested_jump_host(
        patch,
        host=jump_host_host,
        port=jump_host_port,
        username=jump_host_username,
        mode=jump_host_mode,
        key_path=jump_host_key_path,
        password_var=jump_host_password_var,
        password=jump_host_password,
        edge_port=jump_host_edge_port,
        shell_command=jump_host_shell_command,
        terminal_setup_command=jump_host_terminal_setup_command,
    )
    return patch


def _group_patch(
    *,
    children: str,
    vars_text: str,
    device_type: str,
    port: str,
    username: str,
    auth_use_agent: str,
    auth_key_path: str,
    auth_password_var: str,
    auth_password: str,
    auth_enable_password_var: str,
    jump_host_host: str,
    jump_host_port: str,
    jump_host_username: str,
    jump_host_mode: str,
    jump_host_key_path: str,
    jump_host_password_var: str,
    jump_host_password: str,
    jump_host_edge_port: str,
    jump_host_shell_command: str,
    jump_host_terminal_setup_command: str,
) -> dict[str, Any]:
    patch: dict[str, Any] = {}
    child_names = _csv_values(children)
    if child_names:
        patch["children"] = child_names

    vars_payload = _parse_vars_text(vars_text)
    _put_optional_device_type(vars_payload, "device_type", device_type)
    _put_optional_int(vars_payload, "port", port)
    _put_optional(vars_payload, "username", username)
    if vars_payload:
        patch["vars"] = vars_payload

    _put_nested_auth(
        patch,
        use_agent=auth_use_agent,
        key_path=auth_key_path,
        password_var=auth_password_var,
        password=auth_password,
        enable_password_var=auth_enable_password_var,
    )
    _put_nested_jump_host(
        patch,
        host=jump_host_host,
        port=jump_host_port,
        username=jump_host_username,
        mode=jump_host_mode,
        key_path=jump_host_key_path,
        password_var=jump_host_password_var,
        password=jump_host_password,
        edge_port=jump_host_edge_port,
        shell_command=jump_host_shell_command,
        terminal_setup_command=jump_host_terminal_setup_command,
    )
    return patch


def _device_patch(
    *,
    host: str,
    port: str,
    username: str,
    device_type: str,
    tags: str,
    vars_text: str,
    auth_use_agent: str,
    auth_key_path: str,
    auth_password_var: str,
    auth_password: str,
    auth_enable_password_var: str,
    jump_host_host: str,
    jump_host_port: str,
    jump_host_username: str,
    jump_host_mode: str,
    jump_host_key_path: str,
    jump_host_password_var: str,
    jump_host_password: str,
    jump_host_edge_port: str,
    jump_host_shell_command: str,
    jump_host_terminal_setup_command: str,
) -> dict[str, Any]:
    patch: dict[str, Any] = {}
    _put_optional(patch, "host", host)
    _put_optional_int(patch, "port", port)
    _put_optional(patch, "username", username)
    _put_optional_device_type(patch, "device_type", device_type)
    tag_values = _csv_values(tags)
    if tag_values:
        patch["tags"] = tag_values
    vars_payload = _parse_vars_text(vars_text)
    if vars_payload:
        patch["vars"] = vars_payload
    _put_nested_auth(
        patch,
        use_agent=auth_use_agent,
        key_path=auth_key_path,
        password_var=auth_password_var,
        password=auth_password,
        enable_password_var=auth_enable_password_var,
    )
    _put_nested_jump_host(
        patch,
        host=jump_host_host,
        port=jump_host_port,
        username=jump_host_username,
        mode=jump_host_mode,
        key_path=jump_host_key_path,
        password_var=jump_host_password_var,
        password=jump_host_password,
        edge_port=jump_host_edge_port,
        shell_command=jump_host_shell_command,
        terminal_setup_command=jump_host_terminal_setup_command,
    )
    return patch


def _put_nested_auth(
    patch: dict[str, Any],
    *,
    use_agent: str,
    key_path: str,
    password_var: str,
    password: str,
    enable_password_var: str,
) -> None:
    auth: dict[str, Any] = {}
    agent = _optional_bool(use_agent)
    if agent is not None:
        auth["use_agent"] = agent
    _put_optional(auth, "key_path", key_path)
    _put_optional(auth, "password_var", password_var)
    _put_optional(auth, "password", password)
    _put_optional(auth, "enable_password_var", enable_password_var)
    if auth:
        patch["auth"] = auth


def _put_nested_jump_host(
    patch: dict[str, Any],
    *,
    host: str,
    port: str,
    username: str,
    mode: str,
    key_path: str,
    password_var: str,
    password: str,
    edge_port: str,
    shell_command: str,
    terminal_setup_command: str,
) -> None:
    jump_host: dict[str, Any] = {}
    _put_optional(jump_host, "host", host)
    _put_optional_int(jump_host, "port", port)
    _put_optional(jump_host, "username", username)
    _put_optional_jump_host_mode(jump_host, "mode", mode)
    _put_optional(jump_host, "key_path", key_path)
    _put_optional(jump_host, "password_var", password_var)
    _put_optional(jump_host, "password", password)
    _put_optional_int(jump_host, "edge_port", edge_port)
    _put_optional_single_line(jump_host, "shell_command", shell_command)
    _put_optional_single_line(
        jump_host,
        "terminal_setup_command",
        terminal_setup_command,
    )
    if jump_host:
        patch["jump_host"] = jump_host


def _put_optional(target: dict[str, Any], key: str, value: str) -> None:
    cleaned = value.strip()
    if cleaned:
        target[key] = cleaned


def _put_optional_int(target: dict[str, Any], key: str, value: str) -> None:
    cleaned = value.strip()
    if not cleaned:
        return
    try:
        target[key] = int(cleaned)
    except ValueError as exc:
        raise InventoryError(f"{key} must be an integer") from exc


def _put_optional_device_type(target: dict[str, Any], key: str, value: str) -> None:
    cleaned = value.strip()
    if not cleaned:
        return
    if cleaned not in _DEVICE_TYPES:
        raise InventoryError(f"device_type must be one of {', '.join(_DEVICE_TYPES)}")
    target[key] = cleaned


def _put_optional_jump_host_mode(target: dict[str, Any], key: str, value: str) -> None:
    cleaned = value.strip()
    if not cleaned:
        return
    if cleaned not in _JUMP_HOST_MODES:
        raise InventoryError(f"jump_host mode must be one of {', '.join(_JUMP_HOST_MODES)}")
    target[key] = cleaned


def _put_optional_single_line(target: dict[str, Any], key: str, value: str) -> None:
    cleaned = value.strip()
    if not cleaned:
        return
    if "\n" in cleaned or "\r" in cleaned:
        raise InventoryError(f"{key} must be a single line")
    target[key] = cleaned


def _optional_bool(value: str) -> bool | None:
    cleaned = value.strip().lower()
    if not cleaned:
        return None
    if cleaned == "true":
        return True
    if cleaned == "false":
        return False
    raise InventoryError("use_agent must be true or false")


def _csv_values(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _parse_vars_text(value: str) -> dict[str, str]:
    vars_payload: dict[str, str] = {}
    for line_no, raw_line in enumerate(value.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if "=" not in line:
            raise InventoryError(f"vars line {line_no} must be key=value")
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not key:
            raise InventoryError(f"vars line {line_no} has an empty key")
        vars_payload[key] = raw_value.strip()
    return vars_payload
