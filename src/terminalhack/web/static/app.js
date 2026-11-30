/* terminalhack — client-side glue.
 *
 * Why this file exists
 * --------------------
 * The GUI is server-rendered (FastAPI + Jinja) with HTMX for partial
 * updates, so we deliberately keep JS thin. Anything beyond a
 * one-liner has a comment explaining why; the goal is that an operator
 * reading the source can predict every behaviour without a debugger.
 *
 * What's NOT here
 * ---------------
 * * No build step, no bundler, no JS framework.
 * * No HTMX patches: HTMX itself is loaded via CDN in base.html and we
 *   only listen to a couple of its events.
 * * No xterm.js wiring: that arrives with the Run page in Phase 2.
 */

(function () {
  "use strict";

  // ------------------------------------------------------------------
  // Active-nav fallback
  //
  // CSS already handles the active-nav highlight via attribute matching
  // (see app.css). This block is the JS belt to that suspenders for
  // the case where the server didn't set ``<body data-nav>``: we
  // infer the slug from the URL path. We also add ``aria-current`` so
  // screen readers announce the active link, which CSS can't do.
  // ------------------------------------------------------------------
  function applyActiveNav() {
    const body = document.body;
    let nav = body.dataset.nav || "";
    if (!nav) {
      const path = window.location.pathname.replace(/\/+$/, "") || "/";
      if (path === "/") nav = "home";
      else nav = path.split("/")[1] || "";
      body.dataset.nav = nav;
    }
    document.querySelectorAll("a[data-nav-link]").forEach(function (a) {
      if (a.dataset.navLink === nav) {
        a.setAttribute("aria-current", "page");
      } else {
        a.removeAttribute("aria-current");
      }
    });
  }

  // ------------------------------------------------------------------
  // Generic copy-to-clipboard for any element with [data-copy].
  //
  // Usage in templates:
  //   <button data-copy="text to copy">Copy</button>
  //   <button data-copy-target="#some-id">Copy</button>
  //
  // We restore the original label after 1.2s so the user sees the
  // confirmation without us managing per-button state.
  // ------------------------------------------------------------------
  function bindCopyButtons() {
    document.addEventListener("click", function (event) {
      const btn = event.target.closest("[data-copy], [data-copy-target]");
      if (!btn) return;

      let text = btn.dataset.copy;
      if (!text && btn.dataset.copyTarget) {
        const target = document.querySelector(btn.dataset.copyTarget);
        if (target) text = target.innerText;
      }
      if (!text) return;

      navigator.clipboard.writeText(text).then(function () {
        const original = btn.innerHTML;
        btn.innerHTML = "Copied";
        setTimeout(function () {
          btn.innerHTML = original;
        }, 1200);
      });
    });
  }

  // ------------------------------------------------------------------
  // Generic table-row filter
  //
  // Any <input> with [data-filter-target="#some-tbody"] becomes a live
  // filter for that table body's rows. Each <tr> opts in by setting
  // ``data-search`` to a single, lower-cased haystack string built
  // server-side; we just split the user query on whitespace and require
  // every term to appear in the haystack (AND, substring, case-insensitive).
  //
  // An optional [data-filter-empty="#id"] node is shown when every row
  // is hidden, which avoids the silent "I typed something but the page
  // is just blank" failure mode.
  //
  // We bind on ``input`` for snappy feedback; the table is bounded
  // (tens to a few hundred rows) so the cost is negligible.
  // ------------------------------------------------------------------
  function applyFilter(input) {
    const targetSel = input.dataset.filterTarget;
    if (!targetSel) return;
    const tbody = document.querySelector(targetSel);
    if (!tbody) return;

    const terms = input.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    let visible = 0;
    tbody.querySelectorAll("tr[data-search]").forEach(function (row) {
      const hay = row.dataset.search || "";
      const match = terms.every(function (t) {
        return hay.indexOf(t) !== -1;
      });
      row.classList.toggle("hidden", !match);
      if (match) visible += 1;
    });

    const emptySel = input.dataset.filterEmpty;
    if (emptySel) {
      const empty = document.querySelector(emptySel);
      if (empty) {
        empty.classList.toggle("hidden", visible !== 0 || terms.length === 0);
      }
    }
  }

  function bindFilters() {
    document.querySelectorAll("input[data-filter-target]").forEach(function (input) {
      input.addEventListener("input", function () {
        applyFilter(input);
      });
    });
  }

  // ------------------------------------------------------------------
  // HTMX error handling
  //
  // If the server returns a 401 to an HTMX request, the default HTMX
  // behaviour is to swap the JSON body into the page. That's hostile,
  // so we intercept and bounce the user to /auth/login instead. The
  // ``next=`` parameter preserves where they were heading.
  //
  // For any other error we just log; HTMX will swap the response body
  // (typically an HTML error page) into the target as usual.
  // ------------------------------------------------------------------
  function bindHtmxErrors() {
    document.body.addEventListener("htmx:responseError", function (event) {
      const xhr = event.detail.xhr;
      if (xhr && xhr.status === 401) {
        const next = encodeURIComponent(window.location.pathname + window.location.search);
        window.location.assign("/auth/login?next=" + next);
      } else if (xhr) {
        console.warn("htmx error", xhr.status, xhr.statusText);
      }
    });
  }

  // ------------------------------------------------------------------
  // Boot
  // ------------------------------------------------------------------
  function init() {
    applyActiveNav();
    bindCopyButtons();
    bindFilters();
    bindHtmxErrors();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
