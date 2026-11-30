"""Filter and select devices from an inventory using a small expression DSL.

The selector grammar is intentionally tiny:

    selector := term ((',' | whitespace) term)*
    term     := ['!'] expr
    expr     := group_ref | tag_ref | name_ref | wildcard

* ``g:NAME``         - all devices in group NAME
* ``t:TAG``          - all devices carrying TAG
* ``NAME``           - device with the literal name NAME
* ``*`` / ``all``    - every device
* ``!TERM``          - exclude

Examples::

    "g:edge-routers"
    "g:apac,!t:lab"
    "t:sdwan !edge-01 !edge-02"
    "r1,r2,t:critical"
    "all,!g:experimental"

This module is pure: no I/O, no async. It exists so the CLI, TUI, and
playbook runner all compute the target set the same way.
"""

from __future__ import annotations

from collections.abc import Iterable

from terminalhack.errors import InventoryError
from terminalhack.inventory.models import Device, Inventory


def select_devices(inventory: Inventory, selector: str) -> tuple[Device, ...]:
    """Return the unique, ordered set of devices matching ``selector``.

    Order is the inventory order (insertion order from YAML), which is stable
    and useful for deterministic output panes.
    """
    if not selector or not selector.strip():
        raise InventoryError("empty selector")

    include: set[str] = set()
    exclude: set[str] = set()

    has_positive_term = False
    for term in _split_terms(selector):
        negate = term.startswith("!")
        if negate:
            term = term[1:].strip()
            if not term:
                raise InventoryError(f"empty negation in selector {selector!r}")
        else:
            has_positive_term = True

        names = _expand_term(inventory, term)
        if negate:
            exclude.update(names)
        else:
            include.update(names)

    if not has_positive_term:
        # Default to all when only exclusions were given.
        include = {d.name for d in inventory.devices}

    selected = include - exclude
    return tuple(d for d in inventory.devices if d.name in selected)


def _split_terms(selector: str) -> tuple[str, ...]:
    """Split selector terms on commas or whitespace while preserving empty commas."""
    terms: list[str] = []
    for raw_part in selector.split(","):
        part = raw_part.strip()
        if not part:
            raise InventoryError(f"empty term in selector {selector!r}")
        terms.extend(part.split())
    return tuple(terms)


def _expand_term(inventory: Inventory, term: str) -> Iterable[str]:
    if term in ("*", "all"):
        return [d.name for d in inventory.devices]
    if term.startswith("g:"):
        group_name = term[2:].strip()
        if not group_name:
            raise InventoryError("group selector 'g:' missing name")
        try:
            group = inventory.group(group_name)
        except KeyError as exc:
            raise InventoryError(str(exc)) from exc
        return [d.name for d in group.devices]
    if term.startswith("t:"):
        tag = term[2:].strip()
        if not tag:
            raise InventoryError("tag selector 't:' missing name")
        return [d.name for d in inventory.devices if tag in d.tags]
    # Literal device name.
    try:
        inventory.device(term)
    except KeyError as exc:
        raise InventoryError(str(exc)) from exc
    return [term]
