/* terminalhack — live run page runtime.
 *
 * Why this file exists
 * --------------------
 * ``run_live.html`` renders a server-side snapshot of an execution
 * session (header pill, planned commands, per-device tiles). The page
 * is fully readable without JavaScript, but the *live* experience —
 * streaming command output into xterm.js terminals, ticking the
 * duration counter, flipping pills as devices finish — is owned by
 * this script.
 *
 * Architecture
 * ------------
 * On boot we:
 *   1. Read ``#run-config`` for the bootstrap payload (session id,
 *      WebSocket path, device list, server-rendered snapshot).
 *   2. Mount one ``xterm.js`` Terminal per ``[data-device-tile]``
 *      element, wired up via the ``FitAddon`` so each terminal fills
 *      its tile and reflows on viewport changes.
 *   3. Format the absolute "Started" timestamp from the
 *      ``data-started-wall`` epoch (server can't know the operator's
 *      timezone) and start a 1-second duration ticker if the run is
 *      still in flight.
 *   4. Open ``WebSocket(/ws/run/<sid>)`` and dispatch every JSON
 *      frame onto idempotent rendering helpers. The first frame is
 *      always a ``session_snapshot`` (see ``routes/run.py``); the hub
 *      replays buffered events before tailing live ones, and a
 *      reconnect re-issues the same replay-then-tail sequence — that
 *      is why every handler resets-then-reapplies state rather than
 *      mutating in-place.
 *
 * Cancellation
 * ------------
 * The cancel button is HTMX-driven (``hx-post`` + ``HX-Redirect``);
 * we don't intercept the click. The browser navigates away, the
 * ``beforeunload`` hook tears down the socket cleanly, and the
 * reloaded ``/run/<sid>`` page renders the post-cancel snapshot.
 *
 * Reconnect policy
 * ----------------
 *   * Normal close (1000) after a finished run: surface "Stream
 *     ended." and stop. The page is now a static read-only view.
 *   * Auth failure (1008, no "unknown run" reason): the server
 *     already closed the socket; redirect to ``/auth/login?next=``.
 *   * Unknown session (1008, reason starts with "unknown run"):
 *     surface "Session not found" — the operator likely deep-linked
 *     a stale URL.
 *   * Server error (1011): surface "Server error." Don't auto-retry
 *     since the underlying problem is unlikely to recover quickly.
 *   * Anything else (network blip, server restart): backoff retry up
 *     to ``MAX_RECONNECT_ATTEMPTS``. Each successful frame resets the
 *     attempt counter to 0.
 *
 * What's NOT here
 * ---------------
 *   * No build step. No bundler. No JS framework. Same policy as
 *     ``app.js`` — operator should be able to reason about every
 *     line by reading the source.
 *   * No HTMX patches: ``app.js`` already handles 401 redirects for
 *     HTMX requests; the cancel button rides on that.
 *   * No SSH input back to the device. Terminals are read-only
 *     displays (``disableStdin: true``).
 */

(function () {
  "use strict";

  // ------------------------------------------------------------------
  // Constants
  // ------------------------------------------------------------------

  // The full list of status-pill modifier classes we toggle on the
  // header pill and per-device pills. Centralised so a future "stalled"
  // status only needs adding here and in the dispatcher map below.
  var STATUS_PILL_CLASSES = [
    "status-pill--ok",
    "status-pill--err",
    "status-pill--warn",
    "status-pill--info",
    "status-pill--muted",
  ];

  // Tile border-colour modifier classes (see app.css). The default
  // server render uses ``term-tile--connecting``; JS upgrades it as
  // events arrive. We strip every modifier before adding the new one
  // so a tile never ends up with two state-classes at once.
  var TILE_STATE_CLASSES = [
    "term-tile--connecting",
    "term-tile--running",
    "term-tile--done",
    "term-tile--failed",
    "term-tile--cancelled",
  ];

  // Map server-side session status -> header-pill modifier class.
  // Mirrors the ``{% if session.status == "X" %}`` arms in the
  // template; if those ever drift, both must be updated.
  var SESSION_STATUS_PILL = {
    success: "status-pill--ok",
    failed: "status-pill--err",
    partial: "status-pill--warn",
    cancelled: "status-pill--warn",
    running: "status-pill--info",
  };

  // Reconnect backoff ladder (ms). After ``MAX_RECONNECT_ATTEMPTS``
  // failures with no successful frame in between, we give up and ask
  // the operator to reload. The schedule is short so a transient
  // proxy hiccup recovers in seconds; total wall time before giving
  // up is ~1+2+4+8*5 = ~47s which feels honest without being noisy.
  var RECONNECT_DELAYS_MS = [1000, 2000, 4000, 8000];
  var MAX_RECONNECT_ATTEMPTS = 8;
  var STALE_STREAM_TIMEOUT_MS = 30000;
  var STALE_STREAM_CLOSE_CODE = 4000;

  // ANSI SGR escapes used for our own "system" lines written into
  // xterm (skipped steps, guardrail notices, error banners). Network
  // device output passes through unchanged so any vendor colours the
  // device emits are preserved.
  var ANSI = {
    reset: "\x1b[0m",
    red: "\x1b[31m",
    green: "\x1b[32m",
    yellow: "\x1b[33m",
    cyan: "\x1b[36m",
    dim: "\x1b[2m",
    bold: "\x1b[1m",
  };

  // xterm.js theme. Hex values mirror the Tailwind ``brand-*``
  // palette in ``base.html``'s tailwind.config so the terminals
  // visually belong to the same surface as the surrounding chrome.
  // Inlined rather than imported because xterm.js needs the colours
  // at construction time and the overhead of fetching a CSS variable
  // here would race the initial paint.
  var TERM_THEME = {
    // Light theme. Background mirrors the page surface (slate-50) and the
    // ANSI palette is darkened so coloured device output stays legible on
    // white. Kept in sync with the light brand palette in base.html.
    background: "#f8fafc", // slate-50
    foreground: "#1e293b", // slate-800
    cursor: "#0284c7", // brand-accent (light)
    cursorAccent: "#f8fafc",
    selectionBackground: "rgba(2,132,199,0.20)",
    black: "#1e293b",
    red: "#dc2626",
    green: "#059669",
    yellow: "#b45309",
    blue: "#2563eb",
    magenta: "#7c3aed",
    cyan: "#0891b2",
    white: "#475569",
    brightBlack: "#64748b",
    brightRed: "#ef4444",
    brightGreen: "#10b981",
    brightYellow: "#d97706",
    brightBlue: "#3b82f6",
    brightMagenta: "#9333ea",
    brightCyan: "#06b6d4",
    brightWhite: "#1e293b",
  };

  // Shared font stack, kept in sync with ``term-tile__cmd`` /
  // ``term-tile__name`` in app.css so the terminals visually
  // continue from the tile chrome.
  var TERM_FONT_FAMILY =
    '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

  // ------------------------------------------------------------------
  // Helpers
  // ------------------------------------------------------------------

  /**
   * Replace whichever ``status-pill--*`` modifier is currently on
   * ``el`` with ``cls``. ``cls`` may be ``""`` to strip without
   * adding anything (callers do that when re-rendering on reconnect).
   */
  function setPillClass(el, cls) {
    if (!el) return;
    STATUS_PILL_CLASSES.forEach(function (c) {
      el.classList.remove(c);
    });
    if (cls) el.classList.add(cls);
  }

  /**
   * Same idea for the per-tile state class on ``article.term-tile``.
   */
  function setTileClass(tileRoot, cls) {
    if (!tileRoot) return;
    TILE_STATE_CLASSES.forEach(function (c) {
      tileRoot.classList.remove(c);
    });
    if (cls) tileRoot.classList.add(cls);
  }

  /**
   * Format the started-at epoch as a locale-aware string. We render
   * absolute time rather than "5 minutes ago" because ops folks
   * cross-reference the run with vendor-side timestamps and a
   * relative string is hostile when reading logs after the fact.
   *
   * Returns "—" if the input is not a finite number; the server may
   * pass ``None`` -> ``null`` for a run created in an odd state.
   */
  function formatStarted(epochSeconds) {
    var n = Number(epochSeconds);
    if (!isFinite(n) || n <= 0) return "—";
    var d = new Date(n * 1000);
    if (isNaN(d.getTime())) return "—";
    return d.toLocaleString();
  }

  /**
   * Render a duration in the same ``X.YYs`` shape the server uses for
   * the snapshot (``"%.2fs" | format``) so the live ticker and the
   * post-completion render are visually identical.
   */
  function formatDurationSeconds(seconds) {
    if (!isFinite(seconds) || seconds < 0) return "—";
    return seconds.toFixed(2) + "s";
  }

  /**
   * Append a "system notice" line to a terminal. Used for things the
   * device didn't emit but the user needs to see in the same
   * timeline: "[skipped: tag filter]", "[guardrail block: rule X]",
   * etc. ``\r\n`` ensures we always start on a new line; xterm.js's
   * ``convertEol`` would also turn ``\n`` into ``\r\n`` but being
   * explicit costs us nothing and keeps the wire shape unambiguous.
   */
  function noticeText(text, color) {
    var c = color || ANSI.cyan;
    return "\r\n" + c + text + ANSI.reset + "\r\n";
  }

  // ------------------------------------------------------------------
  // TileController — owns one xterm Terminal + its surrounding chrome
  // ------------------------------------------------------------------
  //
  // Created once per device tile at boot. Every per-device event
  // handler in ``RunApp.dispatch`` looks up the controller via
  // ``this.tiles.get(device)`` and invokes one of the methods below;
  // those methods are the only path that mutates per-tile DOM, which
  // makes "what can change in this tile?" trivially answerable.
  function createTileController(tileRoot) {
    var statusEl = tileRoot.querySelector("[data-device-status]");
    var cmdEl = tileRoot.querySelector("[data-device-cmd]");
    var mountEl = tileRoot.querySelector("[data-terminal]");

    // Construct the Terminal. ``disableStdin`` makes xterm ignore
    // keyboard input, which matches what we want (the page is a
    // viewer, not an interactive shell). ``convertEol`` translates
    // bare ``\n`` from network devices into proper ``\r\n``;
    // omitting this leaves you with output stair-stepping down the
    // screen because the cursor never returns to column 0.
    var term = new window.Terminal({
      convertEol: true,
      cursorBlink: false,
      disableStdin: true,
      scrollback: 5000,
      fontFamily: TERM_FONT_FAMILY,
      fontSize: 12,
      lineHeight: 1.2,
      theme: TERM_THEME,
    });

    var fitAddon = new window.FitAddon.FitAddon();
    term.loadAddon(fitAddon);

    // Mount + initial fit. ``open`` requires the parent to be in
    // the DOM (it is — we're called from DOMContentLoaded). The
    // first ``fit`` is wrapped in rAF so layout has had a chance
    // to settle; calling ``fit`` against a 0-height parent throws
    // inside xterm.js.
    term.open(mountEl);
    requestAnimationFrame(function () {
      try {
        fitAddon.fit();
      } catch (e) {
        // Tile is hidden / detached. Not fatal — we'll fit again
        // on the next ResizeObserver tick if/when it becomes
        // visible.
        console.debug("run.js: initial fit failed", e);
      }
    });

    // Refit when the tile is resized (window resize, sidebar
    // collapse, devtools docking, etc.). ``ResizeObserver`` is the
    // correct primitive here — listening to ``window.resize`` would
    // miss reflows triggered by other JS that doesn't change the
    // viewport.
    var ro = null;
    if (typeof window.ResizeObserver === "function") {
      ro = new window.ResizeObserver(function () {
        try {
          fitAddon.fit();
        } catch (e) {
          // Same as above: ignore transient zero-size reflows.
        }
      });
      ro.observe(mountEl);
    }

    function setStatus(text, pillClass, tileClass) {
      if (statusEl) {
        statusEl.textContent = text;
        setPillClass(statusEl, pillClass);
      }
      if (tileClass) setTileClass(tileRoot, tileClass);
    }

    function setCmd(text) {
      if (!cmdEl) return;
      var display = text || "—";
      cmdEl.textContent = display;
      cmdEl.title = text || "";
    }

    /**
     * Write a chunk of device output. ``stream`` is "stdout" or
     * "stderr"; we colourise stderr in red so operators can pick out
     * connection errors / vendor warnings at a glance without
     * breaking ANSI sequences the device may have sent itself.
     */
    function writeOutput(text, stream) {
      if (typeof text !== "string" || text.length === 0) return;
      if (stream === "stderr") {
        term.write(ANSI.red + text + ANSI.reset);
      } else {
        term.write(text);
      }
    }

    /**
     * Write a system notice ("[skipped]", "[guardrail block]") on
     * its own line in the colour the caller picked.
     */
    function writeNotice(text, color) {
      term.write(noticeText(text, color));
    }

    /**
     * Reset everything to baseline before the hub replays state
     * from scratch on reconnect. We clear the buffer (``reset``
     * also returns the cursor home + clears scrollback), reset the
     * pill text/colour, and put the tile back into the
     * ``connecting`` style. The hub's replay will immediately
     * upgrade us back to the right state.
     */
    function reset() {
      term.reset();
      setStatus("connecting", "status-pill--info", "term-tile--connecting");
      setCmd("");
    }

    function dispose() {
      if (ro) ro.disconnect();
      term.dispose();
    }

    return {
      // Methods used by RunApp. The shape is intentionally narrow:
      // everything that touches the tile goes through one of these.
      setStatus: setStatus,
      setCmd: setCmd,
      writeOutput: writeOutput,
      writeNotice: writeNotice,
      reset: reset,
      dispose: dispose,
    };
  }

  // ------------------------------------------------------------------
  // RunApp — owns the WebSocket, the dispatcher, and the header DOM
  // ------------------------------------------------------------------
  function createRunApp(cfg) {
    // Server-supplied bootstrap. ``cfg.devices`` is the source of
    // truth for tile order; ``cfg.session`` is the snapshot the
    // server already painted into the page (we keep a copy so we
    // can compare-and-update without re-querying the DOM).
    var sessionId = cfg.session_id;
    var wsPath = cfg.ws_url;
    var devices = cfg.devices;
    var snapshot = cfg.session || {};

    // Per-device controllers, keyed by device name.
    var tiles = new Map();

    // Mutable runtime state. The header DOM is the canonical view;
    // these counters exist so we can update without re-counting the
    // tiles every event. ``isRunning`` mirrors ``snapshot.is_running``
    // initially and is flipped on ``session_end``.
    var stat = {
      connected: 0,
      done: Number(headerStat("data-stat-done")) || 0,
      failed: Number(headerStat("data-stat-failed")) || 0,
      isRunning: !!snapshot.is_running,
    };

    // We track which devices we've already counted into ``done`` /
    // ``failed`` to keep the counters idempotent across the
    // replay-then-live stream. (A reconnect would otherwise double
    // every count as the same ``device_end`` event arrives twice.)
    // Set membership is reset in ``resetForReplay`` so the post-
    // reset replay rebuilds it cleanly.
    var seenDeviceEnd = new Set();
    var seenConnected = new Set();

    // WebSocket bookkeeping.
    var socket = null;
    var reconnectAttempts = 0;
    var reconnectTimer = null;
    var staleTimer = null;
    var closing = false; // true once stop() has been called
    var hasReceivedSnapshot = false; // first snapshot vs. subsequent

    // Duration ticker handle (1Hz interval id). ``null`` when the
    // run isn't ticking (already finished, or never started).
    var tickerId = null;

    // ---- DOM lookups (cached once at start) ---------------------
    var headerStatusEl = document.querySelector("[data-session-status]");
    var headerStartedEl = document.querySelector("[data-session-started]");
    var headerDurationEl = document.querySelector("[data-session-duration]");
    var statTotalEl = document.querySelector("[data-stat-total]");
    var statConnectedEl = document.querySelector("[data-stat-connected]");
    var statDoneEl = document.querySelector("[data-stat-done]");
    var statFailedEl = document.querySelector("[data-stat-failed]");
    var cancelBtn = document.querySelector("[data-cancel-button]");
    var connectionStatusEl = document.querySelector(
      "[data-connection-status]",
    );
    var headerCard = headerStatusEl
      ? headerStatusEl.closest("section")
      : document.body;

    function headerStat(attr) {
      var el = document.querySelector("[" + attr + "]");
      return el ? el.textContent.trim() : "";
    }

    // ---- Tile creation ------------------------------------------
    function mountTiles() {
      devices.forEach(function (device) {
        var root = document.querySelector(
          '[data-device-tile="' + cssEscape(device) + '"]',
        );
        if (!root) {
          console.warn("run.js: missing tile for device", device);
          return;
        }
        try {
          tiles.set(device, createTileController(root));
        } catch (e) {
          console.error("run.js: failed to mount tile for", device, e);
        }
      });
    }

    /**
     * Tiny CSS-escape shim. Device names are operator-controlled
     * (inventory YAML) so they may contain quotes or backslashes
     * that break a naive attribute selector. ``CSS.escape`` is
     * Baseline since 2017 but missing in some embedded WebViews —
     * we fall back to a defensive escape for those.
     */
    function cssEscape(s) {
      if (typeof window.CSS !== "undefined" && window.CSS.escape) {
        return window.CSS.escape(s);
      }
      return String(s).replace(/(["\\])/g, "\\$1");
    }

    // ---- Header rendering ---------------------------------------
    function renderStarted() {
      if (!headerStartedEl) return;
      var raw = headerStartedEl.getAttribute("data-started-wall");
      headerStartedEl.textContent = formatStarted(raw);
    }

    function renderDuration() {
      if (!headerDurationEl) return;
      var raw = headerDurationEl.getAttribute("data-started-wall");
      var n = Number(raw);
      if (!isFinite(n) || n <= 0) {
        headerDurationEl.textContent = "—";
        return;
      }
      // Wall-clock delta. The server uses the asyncio loop's
      // monotonic clock for the authoritative duration on
      // ``session_end``; we use wall-clock here because it's the
      // only thing the browser can compute and the difference is
      // imperceptible at 1Hz resolution.
      var delta = Date.now() / 1000 - n;
      if (delta < 0) delta = 0;
      headerDurationEl.textContent = formatDurationSeconds(delta);
    }

    function startTicker() {
      if (tickerId !== null) return;
      renderDuration();
      tickerId = window.setInterval(renderDuration, 1000);
    }

    function stopTicker() {
      if (tickerId === null) return;
      window.clearInterval(tickerId);
      tickerId = null;
    }

    function setHeaderStatus(status) {
      if (!headerStatusEl) return;
      var cls = SESSION_STATUS_PILL[status] || "status-pill--muted";
      headerStatusEl.textContent = status;
      setPillClass(headerStatusEl, cls);
    }

    function setStat(el, value) {
      if (!el) return;
      el.textContent = String(value);
    }

    function setConnectionStatus(text) {
      if (!connectionStatusEl) return;
      connectionStatusEl.textContent = text || "";
    }

    function setCancelVisible(visible) {
      if (!cancelBtn) return;
      if (visible) {
        cancelBtn.removeAttribute("hidden");
      } else {
        cancelBtn.setAttribute("hidden", "");
      }
    }

    // ---- WebSocket stale-read watchdog ---------------------------
    //
    // A severed TCP/WebSocket path does not always produce a prompt
    // browser close event (mobile sleep, proxy idle timeout, VPN
    // flap). The server sends lightweight ``heartbeat`` frames during
    // quiet SSH periods; if neither a heartbeat nor a real event
    // arrives within this window, we close the socket ourselves and
    // let the existing reconnect backoff open a fresh subscription.
    function clearStaleWatchdog() {
      if (staleTimer === null) return;
      window.clearTimeout(staleTimer);
      staleTimer = null;
    }

    function refreshStaleWatchdog() {
      clearStaleWatchdog();
      if (closing || !stat.isRunning || !socket) return;
      staleTimer = window.setTimeout(function () {
        var staleSocket = socket;
        if (!staleSocket || closing || !stat.isRunning) return;
        try {
          staleSocket.close(STALE_STREAM_CLOSE_CODE, "stale stream");
        } catch (e) {
          // Browser may have already torn it down. Force the same
          // recovery path we'd get from a close event.
          socket = null;
          scheduleReconnect();
        }
      }, STALE_STREAM_TIMEOUT_MS);
    }

    /**
     * Show or update an error banner inside the header card. The
     * server pre-renders one when the snapshot already carries an
     * error; for live errors arriving via the socket we lazily
     * create a node with the same shape so visual treatment is
     * consistent.
     */
    function setHeaderError(message) {
      var existing = headerCard.querySelector("[data-session-error]");
      if (!message) {
        if (existing) existing.remove();
        return;
      }
      if (!existing) {
        existing = document.createElement("p");
        existing.setAttribute("data-session-error", "");
        existing.className =
          "mt-3 rounded border border-brand-err/40 bg-brand-err/10 " +
          "px-3 py-2 text-xs text-brand-err";
        headerCard.appendChild(existing);
      }
      existing.textContent = message;
    }

    // ---- Reset for replay ---------------------------------------
    //
    // The hub guarantees: every new subscription receives a
    // ``session_snapshot`` first, then the buffered replay events
    // in original order, then the live tail. On the *first*
    // connection the page already shows the right initial state,
    // so the snapshot is a no-op. On a *reconnect* the previous
    // socket may have emitted partial output that we'd otherwise
    // duplicate, so we wipe per-tile state and let the replay
    // rebuild it. Snapshot detection: the second + N'th time we
    // see a ``session_snapshot`` frame.
    function resetForReplay() {
      tiles.forEach(function (tile) {
        tile.reset();
      });
      stat.connected = 0;
      stat.done = 0;
      stat.failed = 0;
      seenDeviceEnd.clear();
      seenConnected.clear();
      setStat(statConnectedEl, 0);
      setStat(statDoneEl, 0);
      setStat(statFailedEl, 0);
      setHeaderError("");
    }

    // ---- Event dispatch -----------------------------------------
    //
    // One handler per ``kind``. Every handler is idempotent: calling
    // it twice with the same payload yields the same DOM (modulo
    // ``output_chunk`` which appends — see ``resetForReplay``).
    function dispatch(payload) {
      if (!payload || typeof payload.kind !== "string") return;
      var fn = HANDLERS[payload.kind];
      if (!fn) {
        // Forward-compat: unknown event kinds (e.g. a server that's
        // newer than this script) are silently ignored. The
        // alternative — bailing out — would freeze the UI on the
        // first unknown event.
        return;
      }
      try {
        fn(payload);
      } catch (e) {
        console.error("run.js: handler crashed for", payload.kind, e);
      }
    }

    function tileFor(payload) {
      if (!payload || typeof payload.device !== "string") return null;
      return tiles.get(payload.device) || null;
    }

    var HANDLERS = {
      session_snapshot: function (p) {
        // First snapshot: the page is already in the right state,
        // we just sync ``stat.isRunning`` and the cancel button.
        // Subsequent snapshots = reconnect; wipe and let replay
        // rebuild.
        var s = p.session || {};
        if (hasReceivedSnapshot) {
          resetForReplay();
        }
        hasReceivedSnapshot = true;
        if (typeof s.is_running === "boolean") {
          stat.isRunning = s.is_running;
        }
        setCancelVisible(stat.isRunning);
        if (typeof s.status === "string") setHeaderStatus(s.status);
        if (s.result) {
          if (typeof s.result.success_count === "number") {
            stat.done = s.result.success_count;
            setStat(statDoneEl, stat.done);
          }
          if (typeof s.result.failed_count === "number") {
            stat.failed = s.result.failed_count;
            setStat(statFailedEl, stat.failed);
          }
          if (typeof s.result.duration_seconds === "number") {
            // Snapshot has the authoritative final duration; freeze
            // the ticker on it.
            stopTicker();
            if (headerDurationEl) {
              headerDurationEl.textContent = formatDurationSeconds(
                s.result.duration_seconds,
              );
            }
          }
        }
        if (s.error && s.status !== "cancelled") setHeaderError(s.error);
        if (stat.isRunning) {
          startTicker();
        } else {
          stopTicker();
        }
      },

      session_start: function () {
        // The snapshot already covered everything ``session_start``
        // would tell us. Kept here so the dispatcher table is
        // exhaustive over EventKind.
      },

      session_end: function (p) {
        stat.isRunning = false;
        setCancelVisible(false);
        stopTicker();
        // Authoritative final duration from the engine.
        if (typeof p.duration_seconds === "number" && headerDurationEl) {
          headerDurationEl.textContent = formatDurationSeconds(
            p.duration_seconds,
          );
        }
        // Status derivation matches _summarize_session in
        // routes/run.py: failed_count > 0 => failed (or partial if
        // some succeeded). We can't see ``session.error`` from this
        // event, so the "cancelled" status only appears via the
        // snapshot delivered after the page reload that follows the
        // cancel button. That's fine — by the time session_end fires
        // for a cancelled run, the page is already navigating away.
        var failed = Number(p.failed_count) || 0;
        var success = Number(p.success_count) || 0;
        var status;
        if (failed > 0 && success > 0) status = "partial";
        else if (failed > 0) status = "failed";
        else status = "success";
        setHeaderStatus(status);
        // Sync the counters one last time in case we missed a
        // device_end (shouldn't happen, but defence in depth).
        setStat(statDoneEl, success);
        setStat(statFailedEl, failed);
      },

      device_start: function (p) {
        var tile = tileFor(p);
        if (!tile) return;
        tile.setStatus(
          "connecting",
          "status-pill--info",
          "term-tile--connecting",
        );
      },

      device_connected: function (p) {
        var tile = tileFor(p);
        if (!tile) return;
        tile.setStatus("connected", "status-pill--info", "term-tile--running");
        if (!seenConnected.has(p.device)) {
          seenConnected.add(p.device);
          stat.connected += 1;
          setStat(statConnectedEl, stat.connected);
        }
      },

      device_failed: function (p) {
        var tile = tileFor(p);
        var msg = p.error || "device failed";
        var typeTag = p.error_type ? " (" + p.error_type + ")" : "";
        if (tile) {
          tile.setStatus("failed", "status-pill--err", "term-tile--failed");
          tile.setCmd("");
          tile.writeNotice("[device failed: " + msg + typeTag + "]", ANSI.red);
        }
        // ``device_failed`` is a terminal event for that device; the
        // engine emits ``device_end`` immediately after. We don't
        // bump ``stat.failed`` here — that happens in device_end so
        // we have one accounting point.
      },

      command_start: function (p) {
        var tile = tileFor(p);
        if (!tile) return;
        tile.setStatus("running", "status-pill--info", "term-tile--running");
        tile.setCmd(p.command || "");
        // Echo the command as a faint banner so scrollback shows
        // which output belongs to which command. ``$ `` mirrors
        // the conventional shell prompt without claiming to be one.
        if (p.command) {
          tile.writeNotice(
            ANSI.dim + "$ " + p.command + ANSI.reset,
            "",
          );
        }
      },

      output_chunk: function (p) {
        var tile = tileFor(p);
        if (!tile || !p.chunk) return;
        var c = p.chunk;
        tile.writeOutput(c.text || "", c.stream || "stdout");
      },

      command_end: function (p) {
        var tile = tileFor(p);
        if (!tile) return;
        tile.setCmd("");
        if (p.error) {
          tile.writeNotice("[command error: " + p.error + "]", ANSI.red);
        } else if (p.truncated) {
          tile.writeNotice("[output truncated]", ANSI.yellow);
        }
        // Don't change tile colour yet — wait for device_end which
        // is the authoritative per-device terminal event.
      },

      device_end: function (p) {
        var tile = tileFor(p);
        var success = !!p.success;
        if (tile) {
          if (success) {
            tile.setStatus("done", "status-pill--ok", "term-tile--done");
          } else {
            tile.setStatus("failed", "status-pill--err", "term-tile--failed");
          }
          tile.setCmd("");
        }
        // Counter accounting. Idempotent under replay.
        if (!seenDeviceEnd.has(p.device)) {
          seenDeviceEnd.add(p.device);
          if (success) {
            stat.done += 1;
            setStat(statDoneEl, stat.done);
          } else {
            stat.failed += 1;
            setStat(statFailedEl, stat.failed);
          }
        }
      },

      step_skipped: function (p) {
        var tile = tileFor(p);
        if (!tile) return;
        var label = p.step_name ? p.step_name : "step";
        var idx =
          typeof p.step_index === "number" && typeof p.total_steps === "number"
            ? " (" + (p.step_index + 1) + "/" + p.total_steps + ")"
            : "";
        var reason = p.reason ? ": " + p.reason : "";
        tile.writeNotice(
          "[skipped " + label + idx + reason + "]",
          ANSI.yellow,
        );
      },

      guardrail_evaluated: function (p) {
        var tile = tileFor(p);
        if (!tile) return;
        var matches = Array.isArray(p.matches) ? p.matches : [];
        // We surface two cases in xterm:
        //   * outcome=block  — terminal: render in red so the
        //                      operator sees why the command was
        //                      refused.
        //   * outcome=allow with matches=[…warn…] — informational:
        //                      render in yellow.
        // The ``allow`` + empty-matches case (95% of events) is
        // intentionally silent; logging it would drown out real
        // output.
        if (p.outcome === "block") {
          var ruleNames = matches
            .map(function (m) {
              return m.rule_name || "?";
            })
            .join(", ");
          var reason = p.reason ? ": " + p.reason : "";
          tile.writeNotice(
            "[guardrail block" +
              (ruleNames ? " (" + ruleNames + ")" : "") +
              reason +
              "]",
            ANSI.red,
          );
        } else if (p.outcome === "allow" && matches.length > 0) {
          var warnMatches = matches.filter(function (m) {
            return m.severity === "warn";
          });
          if (warnMatches.length > 0) {
            var names = warnMatches
              .map(function (m) {
                return m.rule_name || "?";
              })
              .join(", ");
            tile.writeNotice("[guardrail warn (" + names + ")]", ANSI.yellow);
          }
        }
      },
    };

    // ---- WebSocket lifecycle ------------------------------------
    function wsUrl() {
      // wsPath is a path like "/ws/run/<sid>". We build an absolute
      // URL so the socket lands on the same origin/port regardless
      // of how the page was loaded (hostname, reverse proxy, etc.).
      var loc = window.location;
      var scheme = loc.protocol === "https:" ? "wss:" : "ws:";
      return scheme + "//" + loc.host + wsPath;
    }

    function connect() {
      if (closing) return;
      // Defensive: clear any pending reconnect timer so we don't
      // fire two connect()s if the user e.g. switches tabs back and
      // forth quickly.
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      setConnectionStatus(
        reconnectAttempts === 0
          ? "Connecting…"
          : "Reconnecting (attempt " + reconnectAttempts + ")…",
      );
      var sock;
      try {
        sock = new WebSocket(wsUrl());
      } catch (e) {
        console.error("run.js: WebSocket construction failed", e);
        scheduleReconnect();
        return;
      }
      socket = sock;
      refreshStaleWatchdog();

      sock.addEventListener("open", function () {
        // Don't clear connection status here — wait until we
        // actually receive a frame. A successful TCP handshake
        // doesn't mean the upstream session is ready (the server
        // sends snapshot first, then auth-rejects with 1008 if
        // the cookie was bad mid-flight).
      });

      sock.addEventListener("message", function (event) {
        // Reset the reconnect counter on any successful read so
        // intermittent socket loss doesn't accumulate towards the
        // give-up threshold.
        if (reconnectAttempts > 0) {
          reconnectAttempts = 0;
        }
        var payload;
        try {
          payload = JSON.parse(event.data);
        } catch (e) {
          console.error("run.js: invalid JSON frame", e);
          return;
        }
        setConnectionStatus("");
        dispatch(payload);
        refreshStaleWatchdog();
      });

      sock.addEventListener("close", function (event) {
        clearStaleWatchdog();
        socket = null;
        if (closing) return; // we initiated this; nothing to do
        handleClose(event);
      });

      sock.addEventListener("error", function () {
        // The ``close`` event fires immediately after ``error`` for
        // any failure, so we let close() do all the routing. We
        // intentionally don't surface "error" separately because
        // browsers give us no useful detail (the spec deliberately
        // hides cross-origin failure info).
      });
    }

    function handleClose(event) {
      // Normal shutdown after the run finished server-side. The
      // page is now read-only; let the operator know nothing is
      // live anymore.
      if (event.code === 1000 && !stat.isRunning) {
        clearStaleWatchdog();
        setConnectionStatus("Stream ended.");
        return;
      }

      // Auth / session errors. Reason text disambiguates between
      // "stale cookie" and "wrong session id".
      if (event.code === 1008) {
        var reason = event.reason || "";
        if (reason.indexOf("unknown run") === 0) {
          setConnectionStatus("Session not found.");
          return;
        }
        // No reason / generic 1008 = auth. Bounce through the
        // login page; the ``next`` param brings them back here on
        // success.
        var next = encodeURIComponent(
          window.location.pathname + window.location.search,
        );
        setConnectionStatus("Authentication required — redirecting…");
        window.location.assign("/auth/login?next=" + next);
        return;
      }

      if (event.code === 1011) {
        setConnectionStatus("Server error — reload to retry.");
        return;
      }

      // Anything else: backoff retry. Most likely a network blip
      // or a server reload; retry will get us a fresh snapshot.
      scheduleReconnect();
    }

    function scheduleReconnect() {
      if (closing) return;
      reconnectAttempts += 1;
      if (reconnectAttempts > MAX_RECONNECT_ATTEMPTS) {
        setConnectionStatus("Connection lost — reload to retry.");
        return;
      }
      // Pick a delay from the ladder; use the last entry for any
      // attempt past its length so we don't grow unboundedly.
      var idx = Math.min(
        reconnectAttempts - 1,
        RECONNECT_DELAYS_MS.length - 1,
      );
      var delay = RECONNECT_DELAYS_MS[idx];
      setConnectionStatus(
        "Reconnecting in " + Math.round(delay / 1000) + "s…",
      );
      reconnectTimer = window.setTimeout(function () {
        reconnectTimer = null;
        connect();
      }, delay);
    }

    function stop() {
      closing = true;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      clearStaleWatchdog();
      stopTicker();
      if (socket) {
        try {
          // Code 1000 + reason "page unload" is just for log
          // legibility; the server doesn't dispatch on either.
          socket.close(1000, "page unload");
        } catch (e) {
          // socket may already be closing; nothing to do.
        }
        socket = null;
      }
      // Disposing terminals on unload isn't strictly necessary
      // (the page is going away) but it stops xterm.js's render
      // loop a frame earlier, which avoids a stutter on slow
      // hardware as Chrome tears the page down.
      tiles.forEach(function (t) {
        try {
          t.dispose();
        } catch (e) {
          /* ignore */
        }
      });
    }

    // ---- Boot ----------------------------------------------------
    function start() {
      mountTiles();
      setStat(statTotalEl, devices.length);
      renderStarted();
      // Initial duration paint: server may have rendered "—" or a
      // final value depending on snapshot.result. Either way, if
      // the run is live we want the live ticker to take over now.
      if (stat.isRunning) {
        startTicker();
      }
      // Hook up the unload teardown before opening the socket so a
      // synchronous error in connect() that immediately schedules
      // a reload (e.g. malformed wsPath) doesn't leak the timer.
      window.addEventListener("beforeunload", stop);
      window.addEventListener("pagehide", stop);
      connect();
    }

    return { start: start };
  }

  // ------------------------------------------------------------------
  // Boot
  // ------------------------------------------------------------------
  function init() {
    var cfgNode = document.getElementById("run-config");
    if (!cfgNode) {
      // Not on the live run page; this script is loaded only by
      // run_live.html so we shouldn't actually hit this branch in
      // production, but keeping the guard makes the file safe to
      // include from anywhere during development.
      return;
    }
    var raw = cfgNode.textContent || cfgNode.innerText || "{}";
    var cfg;
    try {
      cfg = JSON.parse(raw);
    } catch (e) {
      console.error("run.js: invalid #run-config JSON", e);
      return;
    }
    if (
      !cfg ||
      typeof cfg.session_id !== "string" ||
      typeof cfg.ws_url !== "string" ||
      !Array.isArray(cfg.devices)
    ) {
      console.error("run.js: incomplete #run-config", cfg);
      return;
    }
    if (typeof window.Terminal !== "function" || !window.FitAddon) {
      // xterm.js loads via ``defer`` from the same template, so it
      // should be defined by the time DOMContentLoaded fires. If
      // it's not, the operator either disabled JS-from-CDN or the
      // CDN is offline; either way we surface it loudly so the
      // diagnosis is one console line away.
      console.error(
        "run.js: xterm.js / FitAddon not loaded; live view disabled",
      );
      return;
    }
    var app = createRunApp(cfg);
    app.start();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
