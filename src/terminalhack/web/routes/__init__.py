"""HTTP route modules for the terminalhack web GUI.

Each submodule owns one nav section in the left pane:

* :mod:`home` — landing dashboard (counts, last sessions).
* :mod:`inventory` — list of devices/groups, single-device view.
* :mod:`sessions` — recent sessions, per-session detail (commands, logs).
* :mod:`run` — live execution: form, in-flight detail, WebSocket stream.
* :mod:`diff` — inter-device output diff browser.
* :mod:`guardrails` — built-in rule listing + ad-hoc regex tester.
* :mod:`credentials` — set/delete keyring entries (write-only, no read).
* :mod:`auth` — login form for token-cookie issuance.

The Phase 3 (playbook) router will land here later as ``playbook.py``.
"""
