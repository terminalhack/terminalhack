"""Node-backed tests for ``web/static/run.js`` resilience behaviour."""

from __future__ import annotations

import subprocess
from pathlib import Path


def _run_node(script: str, tmp_path: Path) -> None:
    harness = tmp_path / "run-js-resilience-test.mjs"
    harness.write_text(script, encoding="utf-8")
    result = subprocess.run(
        ["node", str(harness)],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 0, result.stderr + result.stdout


def _harness(js_assertions: str) -> str:
    run_js = Path("src/terminalhack/web/static/run.js").resolve()
    return f"""
import fs from "node:fs";
import vm from "node:vm";
import assert from "node:assert/strict";

const source = fs.readFileSync({str(run_js)!r}, "utf8");

let now = 0;
let nextTimerId = 1;
const timers = new Map();

function setTimer(fn, delay, interval) {{
  const id = nextTimerId++;
  timers.set(id, {{
    id,
    fn,
    delay: Number(delay) || 0,
    interval,
    due: now + (Number(delay) || 0),
  }});
  return id;
}}

function clearTimer(id) {{
  timers.delete(id);
}}

function advance(ms) {{
  const target = now + ms;
  while (true) {{
    let next = null;
    for (const timer of timers.values()) {{
      if (timer.due <= target && (!next || timer.due < next.due)) next = timer;
    }}
    if (!next) break;
    now = next.due;
    if (!timers.has(next.id)) continue;
    if (!next.interval) timers.delete(next.id);
    next.fn();
    if (next.interval && timers.has(next.id)) {{
      next.due = now + next.delay;
      timers.set(next.id, next);
    }}
  }}
  now = target;
}}

class FakeClassList {{
  constructor() {{
    this.classes = new Set();
  }}
  add(cls) {{
    this.classes.add(cls);
  }}
  remove(cls) {{
    this.classes.delete(cls);
  }}
}}

class FakeElement {{
  constructor(name) {{
    this.name = name;
    this.textContent = "";
    this.innerText = "";
    this.title = "";
    this.className = "";
    this.children = [];
    this.attributes = new Map();
    this.classList = new FakeClassList();
  }}
  setAttribute(name, value) {{
    this.attributes.set(name, String(value ?? ""));
  }}
  getAttribute(name) {{
    return this.attributes.get(name) ?? null;
  }}
  removeAttribute(name) {{
    this.attributes.delete(name);
  }}
  appendChild(child) {{
    this.children.push(child);
    return child;
  }}
  closest() {{
    return headerCard;
  }}
  querySelector(selector) {{
    return null;
  }}
}}

const configNode = new FakeElement("run-config");
configNode.textContent = JSON.stringify({{
  session_id: "sid",
  ws_url: "/ws/run/sid",
  devices: ["r1"],
  session: {{ is_running: true, status: "running" }},
}});

const headerCard = new FakeElement("header-card");
headerCard.querySelector = function (selector) {{
  if (selector === "[data-session-error]") {{
    return this.children.find((child) => child.attributes.has("data-session-error")) || null;
  }}
  return null;
}};

const elements = {{
  "[data-session-status]": new FakeElement("session-status"),
  "[data-session-started]": new FakeElement("session-started"),
  "[data-session-duration]": new FakeElement("session-duration"),
  "[data-stat-total]": new FakeElement("stat-total"),
  "[data-stat-connected]": new FakeElement("stat-connected"),
  "[data-stat-done]": new FakeElement("stat-done"),
  "[data-stat-failed]": new FakeElement("stat-failed"),
  "[data-cancel-button]": new FakeElement("cancel-button"),
  "[data-connection-status]": new FakeElement("connection-status"),
}};
elements["[data-session-started]"].setAttribute("data-started-wall", "1");
elements["[data-session-duration]"].setAttribute("data-started-wall", "1");
elements["[data-stat-done]"].textContent = "0";
elements["[data-stat-failed]"].textContent = "0";
elements["[data-session-status]"].closest = () => headerCard;

const tile = new FakeElement("tile-r1");
const tileChildren = {{
  "[data-device-status]": new FakeElement("device-status"),
  "[data-device-cmd]": new FakeElement("device-cmd"),
  "[data-terminal]": new FakeElement("terminal"),
}};
tile.querySelector = (selector) => tileChildren[selector] || null;
elements['[data-device-tile="r1"]'] = tile;

const document = {{
  readyState: "complete",
  body: headerCard,
  getElementById(id) {{
    return id === "run-config" ? configNode : null;
  }},
  querySelector(selector) {{
    return elements[selector] || null;
  }},
  createElement(name) {{
    return new FakeElement(name);
  }},
  addEventListener() {{}},
}};

class FakeTerminal {{
  loadAddon() {{}}
  open() {{}}
  write() {{}}
  reset() {{}}
  dispose() {{}}
}}

class FakeFitAddon {{
  fit() {{}}
}}

class FakeWebSocket {{
  static instances = [];
  constructor(url) {{
    this.url = url;
    this.listeners = {{}};
    this.closeCalls = [];
    FakeWebSocket.instances.push(this);
  }}
  addEventListener(type, fn) {{
    if (!this.listeners[type]) this.listeners[type] = [];
    this.listeners[type].push(fn);
  }}
  emit(type, event) {{
    for (const fn of this.listeners[type] || []) fn(event);
  }}
  close(code, reason) {{
    this.closeCalls.push({{ code, reason }});
    this.emit("close", {{ code: code || 1000, reason: reason || "" }});
  }}
}}

const window = {{
  location: {{ protocol: "http:", host: "example.test", pathname: "/run/sid", search: "" }},
  Terminal: FakeTerminal,
  FitAddon: {{ FitAddon: FakeFitAddon }},
  WebSocket: FakeWebSocket,
  ResizeObserver: class {{
    observe() {{}}
    disconnect() {{}}
  }},
  CSS: {{ escape: (s) => String(s) }},
  setTimeout: (fn, delay) => setTimer(fn, delay, false),
  clearTimeout: clearTimer,
  setInterval: (fn, delay) => setTimer(fn, delay, true),
  clearInterval: clearTimer,
  requestAnimationFrame: (fn) => setTimer(fn, 0, false),
  addEventListener() {{}},
  console,
}};

const context = vm.createContext({{
  window,
  document,
  console,
  WebSocket: FakeWebSocket,
  requestAnimationFrame: window.requestAnimationFrame,
  setTimeout: window.setTimeout,
  clearTimeout: window.clearTimeout,
  setInterval: window.setInterval,
  clearInterval: window.clearInterval,
}});

vm.runInContext(source, context, {{ filename: "run.js" }});

{js_assertions}
"""


def test_stale_socket_is_closed_and_reconnected(tmp_path: Path) -> None:
    """If no frames arrive for the watchdog window, the client reconnects."""
    _run_node(
        _harness(
            """
assert.equal(FakeWebSocket.instances.length, 1);
const first = FakeWebSocket.instances[0];
first.emit("message", {
  data: JSON.stringify({ kind: "session_snapshot", session: { is_running: true, status: "running" } }),
});

advance(30_000);
assert.equal(first.closeCalls.length, 1);
assert.equal(first.closeCalls[0].code, 4000);
assert.equal(first.closeCalls[0].reason, "stale stream");
assert.match(elements["[data-connection-status]"].textContent, /Reconnecting in 1s/);

advance(1_000);
assert.equal(FakeWebSocket.instances.length, 2);
""",
        ),
        tmp_path,
    )


def test_heartbeat_frame_refreshes_stale_watchdog(tmp_path: Path) -> None:
    """A server heartbeat counts as traffic and prevents premature reconnect."""
    _run_node(
        _harness(
            """
const first = FakeWebSocket.instances[0];
first.emit("message", {
  data: JSON.stringify({ kind: "session_snapshot", session: { is_running: true, status: "running" } }),
});

advance(29_000);
first.emit("message", { data: JSON.stringify({ kind: "heartbeat" }) });
advance(29_000);
assert.equal(first.closeCalls.length, 0);
assert.equal(FakeWebSocket.instances.length, 1);

advance(1_000);
assert.equal(first.closeCalls.length, 1);
assert.equal(FakeWebSocket.instances.length, 1);
advance(1_000);
assert.equal(FakeWebSocket.instances.length, 2);
""",
        ),
        tmp_path,
    )
