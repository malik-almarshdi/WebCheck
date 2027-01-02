"""Isolated browser testing (Phase 3).

Layers, from the outside in:

1. **Egress proxy** (``proxy.py``), in the worker process. The only way out. For every connection it
   resolves the host itself, checks *every* address with the shared egress policy (``webcheck.egress``:
   public addresses, or an approved internal target's networks; metadata, loopback and link-local
   never) and the run's authorised scope, and connects only to an address it checked, so DNS
   rebinding cannot redirect a connection after the check.
2. **Network namespace** (``sandbox.py``). The browser runs in a namespace whose only interface is a
   private loopback: there is no route to any network, so nothing (WebRTC, DNS, QUIC, a compromised
   renderer) can reach anything except the relay.
3. **Relay** (``relay.py``), inside the namespace: listens on its loopback and forwards to the proxy's
   Unix socket (a file, which crosses the namespace boundary; nothing else does).
4. **Chromium**, non-root, with its own sandbox, a fresh profile and context per run, service workers,
   downloads, permissions and background networking off (``child.py``).
5. **Runner** (``runner.py``): unprivileged user, resource limits, a wall-clock timeout that kills the
   whole process group, a private run directory removed afterwards, and output treated as untrusted.

Real websites are tested only with ``WEBCHECK_BROWSER_TESTING=authorized`` and, for each website, an approved
authorisation from its owner, checked when every run starts (``webcheck/browser_authorizations.py``); the
isolation itself is exercised by the test suite against local synthetic applications.
"""
