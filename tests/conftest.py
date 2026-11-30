"""Shared pytest fixtures for the playbook end-to-end tests.

Only provides the *static* test bed (devices, groups, the resolved
:class:`Inventory`). The execution machinery itself (broker, engine,
fake pool, recording sink) is wired up explicitly inside each test so
the wiring is visible at the call site rather than hidden behind a
fixture. End-to-end tests are easier to read when the orchestration
sequence is right there in the test body.

Conventions
-----------

The inventory contains exactly two devices, ``r1`` and ``r2``, in two
single-member groups, ``edge`` and ``core``. Every group and device
carries a small ``vars`` block so we can assert on the variable
precedence merge order:

    group.vars  <  device.vars  <  playbook.vars  <  extra_vars

The values are chosen so each layer has at least one *unique* key
(``site`` only on the group, ``role`` only on the device) and at least
one *shared* key (``location``) that every layer overrides. That way a
single playbook can verify both "lower layers contribute uniquely" and
"higher layers shadow lower layers" with one assertion per layer.

The hosts are loopback addresses (``127.0.0.x``); they're never
actually contacted because the playbook engine is driven through
:class:`tests._fakes.FakePool`, but using valid IPv4 keeps the
:class:`~terminalhack.inventory.models.Device` validator happy.
"""

from __future__ import annotations

import pytest

from terminalhack.inventory.models import (
    Device,
    Group,
    Inventory,
    InventoryDefaults,
)


@pytest.fixture(autouse=True)
def _no_real_agent_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never start a real ``claude``/``codex`` process from a web test.

    Tests that exercise Board agent runs install a runner with a fake
    process factory on ``app.state.terminalhack_agents`` instead.
    """
    monkeypatch.setenv("TERMINALHACK_DISABLE_AGENT_RUNS", "1")


@pytest.fixture
def device_r1() -> Device:
    """Edge router. Belongs to the ``edge`` group.

    The ``vars`` block deliberately overlaps with ``edge.vars``
    (``location``) and adds a device-only key (``role``) so tests can
    distinguish "value came from the group" from "value came from the
    device".
    """
    return Device(
        name="r1",
        host="127.0.0.1",
        username="admin",
        device_type="cisco_ios",
        tags=("edge", "production"),
        vars={
            "role": "edge-router",
            "location": "tokyo-edge-rack-3",
        },
    )


@pytest.fixture
def device_r2() -> Device:
    """Core router. Belongs to the ``core`` group.

    Mirrors :func:`device_r1` so per-device assertions can compare the
    two side-by-side without asymmetric setup noise.
    """
    return Device(
        name="r2",
        host="127.0.0.2",
        username="admin",
        device_type="cisco_ios",
        tags=("core", "production"),
        vars={
            "role": "core-router",
            "location": "osaka-core-rack-1",
        },
    )


@pytest.fixture
def group_edge(device_r1: Device) -> Group:
    """Single-device group containing :func:`device_r1`.

    ``site`` is unique to the group level, ``location`` overlaps with
    the device's own vars (the device should win). This gives the
    variable-precedence test cleanly orthogonal layers to compare.
    """
    return Group(
        name="edge",
        devices=(device_r1,),
        vars={"site": "tokyo", "location": "group-default"},
    )


@pytest.fixture
def group_core(device_r2: Device) -> Group:
    """Single-device group containing :func:`device_r2`."""
    return Group(
        name="core",
        devices=(device_r2,),
        vars={"site": "osaka", "location": "group-default"},
    )


@pytest.fixture
def simple_inventory(
    device_r1: Device,
    device_r2: Device,
    group_edge: Group,
    group_core: Group,
) -> Inventory:
    """Two-device, two-group resolved inventory for E2E tests.

    The defaults block is intentionally bare so test playbooks can
    rely on the device-level ``username`` directly without a fallback
    layer adding noise to the precedence story.
    """
    return Inventory(
        defaults=InventoryDefaults(),
        devices=(device_r1, device_r2),
        groups=(group_edge, group_core),
    )
