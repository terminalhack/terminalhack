"""Safe write helpers for the YAML inventory file.

The loader is intentionally read-focused; this module owns the inverse
operation needed by the web editor: mutate the raw YAML document, validate the
result through the existing loader, then replace the file with a backup.

Reads and writes go through ``ruamel.yaml`` in round-trip mode so a save keeps
the operator's comments, key order, quoting and flow-style lists such as
``tags: [a, b]``. Validation still runs on the final text through the PyYAML
based :func:`load_inventory_from_str`, so what gets written is exactly what the
loader accepts.

Repeated top-level keys (e.g. two ``groups:`` blocks) are handled the way
PyYAML handles them: the last occurrence wins. The earlier, shadowed blocks
are kept verbatim in the file at their original position, so a save neither
changes which block is live nor deletes the operator's text.
"""

from __future__ import annotations

import io
import os
import shutil
import tempfile
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.error import YAMLError
from ruamel.yaml.nodes import MappingNode

from terminalhack.errors import InventoryError
from terminalhack.inventory.loader import load_inventory_from_str
from terminalhack.inventory.models import Inventory

MAX_YAML_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class InventorySaveResult:
    """Result of a successful inventory write."""

    inventory: Inventory
    backup_path: Path


@dataclass(slots=True)
class _Document:
    """A round-trip YAML document plus the formatting needed to re-emit it."""

    data: CommentedMap
    indent: int = 2
    block_seq_indent: int = 0
    seq_indent: int = 2
    #: Shadowed top-level blocks: (index of the live top-level key they
    #: precede in the effective document, verbatim text).
    shadowed: list[tuple[int, str]] = field(default_factory=list)


def load_inventory_document(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Load the raw inventory YAML document as a mutable mapping.

    The result is a ``ruamel.yaml`` ``CommentedMap`` (a ``dict`` subclass)
    that remembers comments and layout. Repeated top-level keys resolve to
    their last occurrence, matching the PyYAML-based loader.
    """
    return _load_document(path).data


def _load_document(path: str | os.PathLike[str]) -> _Document:
    p = Path(path).expanduser()
    if not p.is_file():
        raise InventoryError(f"inventory file not found: {p}")

    try:
        raw_bytes = p.read_bytes()
    except OSError as exc:
        raise InventoryError(f"cannot read inventory {p}: {exc}") from exc

    if len(raw_bytes) > MAX_YAML_BYTES:
        raise InventoryError(
            f"inventory {p} exceeds {MAX_YAML_BYTES} bytes; refusing to parse"
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InventoryError(f"inventory {p} is not valid UTF-8: {exc}") from exc

    try:
        effective, shadowed = _split_shadowed_top_level(text)
        data = _yaml().load(effective)
    except YAMLError as exc:
        raise InventoryError(f"YAML parse error in {p}: {exc}") from exc

    if data is None:
        data = CommentedMap()
    if not isinstance(data, CommentedMap):
        raise InventoryError(
            f"inventory {p} must be a mapping at the top level "
            f"(got {type(data).__name__})"
        )
    indent, block_seq_indent, seq_indent = _guess_indent(effective)
    doc = _Document(
        data=data,
        indent=indent,
        block_seq_indent=block_seq_indent,
        seq_indent=seq_indent,
        shadowed=shadowed,
    )
    _normalise_document(doc.data)
    return doc


def _yaml(doc: _Document | None = None) -> YAML:
    y = YAML(typ="rt")
    y.preserve_quotes = True
    y.allow_unicode = True
    y.width = 4096  # never re-wrap long scalars
    if doc is not None:
        y.indent(
            mapping=doc.indent,
            sequence=doc.seq_indent,
            offset=doc.block_seq_indent,
        )
    return y


def _guess_indent(text: str) -> tuple[int, int, int]:
    """Guess ``(mapping, dash offset, sequence)`` indents from block nesting.

    Looks at the first ``key:`` line followed by a deeper mapping key and the
    first followed by a ``- item`` line. Defaults to the common
    ``devices:\n  - name: x`` style (2 / 2 / 4) used by the example inventory.
    """
    mapping: int | None = None
    offset: int | None = None
    sequence: int | None = None
    content = [
        line.rstrip("\n")
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    for line, nxt in pairwise(content):
        body = line.split(" #", 1)[0].rstrip()
        if not body.endswith(":") or body.lstrip().startswith("- "):
            continue
        base = len(line) - len(line.lstrip(" "))
        nxt_indent = len(nxt) - len(nxt.lstrip(" "))
        if nxt_indent <= base and not nxt.lstrip().startswith("- "):
            continue
        rest = nxt.lstrip(" ")
        if rest.startswith("- "):
            if offset is None:
                offset = nxt_indent - base
                sequence = offset + 1 + (len(rest[1:]) - len(rest[1:].lstrip(" ")))
        elif mapping is None:
            mapping = nxt_indent - base
        if mapping is not None and offset is not None:
            break
    mapping = mapping or 2
    offset = 2 if offset is None else offset
    sequence = sequence or offset + 2
    # ruamel requires the dash to fit inside the sequence indent.
    sequence = max(sequence, offset + 2)
    return mapping, offset, sequence


def _top_level_key_lines(text: str) -> list[tuple[str, int]]:
    """Return ``(key, start_line)`` for each top-level key, duplicates included."""
    node = YAML(typ="rt").compose(text)
    if not isinstance(node, MappingNode):
        return []
    return [(str(k.value), k.start_mark.line) for k, _ in node.value]


def _split_shadowed_top_level(text: str) -> tuple[str, list[tuple[int, str]]]:
    """Cut top-level blocks shadowed by a later duplicate key out of ``text``.

    Returns the effective text (what PyYAML would actually use) and the cut
    blocks, each tagged with the index of the live top-level key it preceded
    so :func:`_dump_document` can put it back in the same place.
    """
    keys = _top_level_key_lines(text)
    last_index = {key: idx for idx, (key, _) in enumerate(keys)}
    if len(last_index) == len(keys):
        return text, []

    lines = text.splitlines(keepends=True)
    kept: list[str] = []
    shadowed: list[tuple[int, str]] = []
    pending: list[str] = []
    live_seen = 0
    cursor = keys[0][1]
    kept.extend(lines[:cursor])  # leading comments / document marker
    for idx, (key, start) in enumerate(keys):
        end = keys[idx + 1][1] if idx + 1 < len(keys) else len(lines)
        block = lines[start:end]
        if last_index[key] != idx:
            pending.append("".join(block))
            continue
        if pending:
            shadowed.append((live_seen, "".join(pending)))
            pending = []
        kept.extend(block)
        live_seen += 1
    return "".join(kept), shadowed


def _dump_document(doc: _Document) -> str:
    buf = io.StringIO()
    _yaml(doc).dump(doc.data, buf)
    text = buf.getvalue()
    if not doc.shadowed:
        return text

    keys = _top_level_key_lines(text)
    lines = text.splitlines(keepends=True)
    inserts: dict[int, list[str]] = {}
    for live_idx, block in doc.shadowed:
        # Fall back to the first live key if it was removed since loading.
        at = keys[live_idx][1] if live_idx < len(keys) else (keys[0][1] if keys else 0)
        inserts.setdefault(at, []).append(block)
    out: list[str] = []
    for lineno, line in enumerate(lines):
        out.extend(inserts.pop(lineno, []))
        out.append(line)
    for blocks in inserts.values():
        out.extend(blocks)
    return "".join(out)


def upsert_defaults(
    path: str | os.PathLike[str],
    defaults: dict[str, Any],
) -> InventorySaveResult:
    """Merge top-level defaults into the inventory document."""
    doc = _load_document(path)
    current = _mapping(doc.data, "defaults")
    _merge_patch(current, defaults)
    _drop_empty_mappings(current)
    doc.data["defaults"] = current
    return _save_document(path, doc)


def upsert_group(
    path: str | os.PathLike[str],
    group_name: str,
    group_patch: dict[str, Any],
) -> InventorySaveResult:
    """Create or update one group without dropping its device list."""
    doc = _load_document(path)
    groups = _mapping(doc.data, "groups")
    raw_group = groups.get(group_name) or CommentedMap()
    if not isinstance(raw_group, dict):
        raise InventoryError(f"group {group_name!r} must be a mapping")

    _merge_patch(raw_group, group_patch)
    if raw_group.get("devices") is None:
        raw_group["devices"] = CommentedSeq()
    _drop_empty_mappings(raw_group)
    groups[group_name] = raw_group
    doc.data["groups"] = groups
    return _save_document(path, doc)


def upsert_device(
    path: str | os.PathLike[str],
    group_name: str,
    device_name: str,
    device_patch: dict[str, Any],
) -> InventorySaveResult:
    """Create or update one device inside ``group_name``."""
    doc = _load_document(path)
    groups = _mapping(doc.data, "groups")
    raw_group = groups.get(group_name) or CommentedMap()
    if not isinstance(raw_group, dict):
        raise InventoryError(f"group {group_name!r} must be a mapping")

    devices = raw_group.get("devices") or CommentedSeq()
    if not isinstance(devices, list):
        raise InventoryError(f"group {group_name!r} devices must be a list")

    updated = False
    for raw_device in devices:
        if not isinstance(raw_device, dict):
            raise InventoryError(f"group {group_name!r} contains a non-mapping device")
        if raw_device.get("name") == device_name:
            # Mutate in place so the device keeps its comments and key order.
            _merge_patch(raw_device, device_patch)
            raw_device["name"] = device_name
            _drop_empty_mappings(raw_device)
            updated = True
            break

    if not updated:
        devices.append(_new_device(device_name, device_patch))

    raw_group["devices"] = devices
    groups[group_name] = raw_group
    doc.data["groups"] = groups
    return _save_document(path, doc)


@dataclass(frozen=True, slots=True)
class InventoryPatchPreview:
    """Dry-run result of :func:`preview_inventory_patch` (nothing written)."""

    inventory: Inventory
    created: tuple[str, ...]
    updated: tuple[str, ...]
    group_created: bool


def preview_inventory_patch(
    path: str | os.PathLike[str],
    group_name: str,
    group_patch: dict[str, Any],
    devices: list[dict[str, Any]],
) -> InventoryPatchPreview:
    """Validate a multi-device change against the current file without writing."""
    _, preview = _patched_document(path, group_name, group_patch, devices)
    return preview


def apply_inventory_patch(
    path: str | os.PathLike[str],
    group_name: str,
    group_patch: dict[str, Any],
    devices: list[dict[str, Any]],
) -> InventorySaveResult:
    """Create/update one group and several of its devices in a single save."""
    doc, _ = _patched_document(path, group_name, group_patch, devices)
    return _save_document(path, doc)


def _patched_document(
    path: str | os.PathLike[str],
    group_name: str,
    group_patch: dict[str, Any],
    devices: list[dict[str, Any]],
) -> tuple[_Document, InventoryPatchPreview]:
    doc = _load_document(path)
    groups = _mapping(doc.data, "groups")
    group_created = group_name not in groups
    raw_group = groups.get(group_name) or CommentedMap()
    if not isinstance(raw_group, dict):
        raise InventoryError(f"group {group_name!r} must be a mapping")
    _merge_patch(raw_group, group_patch)
    raw_list = raw_group.get("devices") or CommentedSeq()
    if not isinstance(raw_list, list):
        raise InventoryError(f"group {group_name!r} devices must be a list")

    owners: dict[str, str] = {}
    for gname, spec in groups.items():
        if gname == group_name or not isinstance(spec, dict):
            continue
        for d in spec.get("devices") or []:
            if isinstance(d, dict) and d.get("name"):
                owners[str(d["name"])] = str(gname)

    created: list[str] = []
    updated: list[str] = []
    for patch in devices:
        name = str(patch.get("name") or "").strip()
        if not name:
            raise InventoryError("every device needs a name")
        if name in owners:
            raise InventoryError(
                f"device {name!r} already exists in group {owners[name]!r}"
            )
        for existing in raw_list:
            if isinstance(existing, dict) and existing.get("name") == name:
                _merge_patch(existing, patch)
                _drop_empty_mappings(existing)
                updated.append(name)
                break
        else:
            raw_list.append(_new_device(name, patch))
            created.append(name)

    raw_group["devices"] = raw_list
    _drop_empty_mappings(raw_group)
    groups[group_name] = raw_group
    doc.data["groups"] = groups
    _normalise_document(doc.data)
    text = _dump_document(doc)
    inventory = load_inventory_from_str(text, source=str(Path(path).expanduser()))
    return doc, InventoryPatchPreview(
        inventory=inventory,
        created=tuple(created),
        updated=tuple(updated),
        group_created=group_created,
    )


def save_inventory_document(
    path: str | os.PathLike[str],
    data: dict[str, Any],
) -> InventorySaveResult:
    """Validate and atomically replace the inventory YAML with ``data``.

    Comments survive when ``data`` came from :func:`load_inventory_document`.
    Shadowed duplicate top-level blocks are only kept by the ``upsert_*`` /
    ``apply_inventory_patch`` helpers, which hold on to the whole document.
    """
    if not isinstance(data, CommentedMap):
        data = CommentedMap(data)
    _normalise_document(data)
    doc = _Document(data=data)
    with suppress(OSError, UnicodeDecodeError):
        current = Path(path).expanduser().read_text(encoding="utf-8")
        doc.indent, doc.block_seq_indent, doc.seq_indent = _guess_indent(current)
    return _save_document(path, doc)


def _save_document(path: str | os.PathLike[str], doc: _Document) -> InventorySaveResult:
    _normalise_document(doc.data)
    return save_inventory_text(Path(path).expanduser(), _dump_document(doc))


def save_inventory_text(
    path: str | os.PathLike[str],
    text: str,
) -> InventorySaveResult:
    """Validate and atomically replace the inventory YAML with raw ``text``."""
    p = Path(path).expanduser()
    raw_bytes = text.encode("utf-8")
    if len(raw_bytes) > MAX_YAML_BYTES:
        raise InventoryError(
            f"inventory import exceeds {MAX_YAML_BYTES} bytes; refusing to save"
        )
    inventory = load_inventory_from_str(text, source=str(p))

    backup_path = _backup_path(p)
    try:
        shutil.copy2(p, backup_path)
    except OSError as exc:
        raise InventoryError(f"cannot create inventory backup {backup_path}: {exc}") from exc

    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "wb",
            dir=str(p.parent),
            prefix=f".{p.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp.write(raw_bytes)
            tmp.flush()
            os.fsync(tmp.fileno())
            tmp_name = tmp.name
        os.replace(tmp_name, p)
    except OSError as exc:
        if tmp_name is not None:
            with suppress(OSError):
                Path(tmp_name).unlink()
        raise InventoryError(f"cannot write inventory {p}: {exc}") from exc

    return InventorySaveResult(inventory=inventory, backup_path=backup_path)


def _normalise_document(data: dict[str, Any]) -> None:
    """Ensure (in place) the raw YAML has the top-level containers we expect."""
    defaults = data.get("defaults")
    groups = data.get("groups")
    if defaults is not None and not isinstance(defaults, dict):
        raise InventoryError("'defaults' must be a mapping")
    if groups is not None and not isinstance(groups, dict):
        raise InventoryError("'groups' must be a mapping of name -> group")
    # Only replace missing/null values so existing nodes keep their comments.
    if not defaults:
        data["defaults"] = defaults if isinstance(defaults, CommentedMap) else CommentedMap()
    if not groups:
        data["groups"] = groups if isinstance(groups, CommentedMap) else CommentedMap()


def _new_device(name: str, patch: dict[str, Any]) -> CommentedMap:
    fresh = CommentedMap()
    fresh["name"] = name
    for key, value in patch.items():
        if key != "name":
            fresh[key] = _to_node(value)
    _drop_empty_mappings(fresh)
    return fresh


def _mapping(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    if value is None:
        value = CommentedMap()
    if not isinstance(value, dict):
        raise InventoryError(f"'{key}' must be a mapping")
    return value


def _drop_empty_mappings(data: dict[str, Any]) -> None:
    for key in ("auth", "jump_host", "vars"):
        value = data.get(key)
        if value == {}:
            data.pop(key, None)


def _merge_patch(target: dict[str, Any], patch: dict[str, Any]) -> None:
    """Merge ``patch`` into ``target``, preserving nested auth/vars blocks."""
    for key, value in patch.items():
        current = target.get(key)
        if (
            key in {"auth", "jump_host", "vars"}
            and isinstance(current, dict)
            and isinstance(value, dict)
        ):
            current.update(value)
            _drop_empty_mappings(current)
            if current:
                target[key] = current
            else:
                target.pop(key, None)
        elif (
            isinstance(current, CommentedSeq)
            and isinstance(value, list)
            and not isinstance(value, CommentedSeq)
        ):
            # Replace the items but keep the sequence node, so `tags: [a, b]`
            # stays a flow list and trailing comments stay attached.
            current[:] = value
        else:
            target[key] = _to_node(value)


def _to_node(value: Any) -> Any:
    """Convert new plain values to round-trip nodes in the file's style.

    Short lists of scalars (``tags``, ``children``) are emitted flow style,
    matching the ``tags: [a, b]`` convention of the example inventory.
    """
    if isinstance(value, (CommentedMap, CommentedSeq)):
        return value
    if isinstance(value, dict):
        node = CommentedMap()
        for k, v in value.items():
            node[k] = _to_node(v)
        return node
    if isinstance(value, list):
        seq = CommentedSeq(_to_node(v) for v in value)
        if all(not isinstance(v, (dict, list)) for v in value):
            seq.fa.set_flow_style()
        return seq
    return value


def _backup_path(path: Path) -> Path:
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    return path.with_name(f"{path.name}.{timestamp}.bak")


__all__ = [
    "MAX_YAML_BYTES",
    "InventoryPatchPreview",
    "InventorySaveResult",
    "apply_inventory_patch",
    "load_inventory_document",
    "preview_inventory_patch",
    "save_inventory_document",
    "save_inventory_text",
    "upsert_defaults",
    "upsert_device",
    "upsert_group",
]
