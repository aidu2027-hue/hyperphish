# Dynamic analysis sandbox (hyper/sandbox)

Purpose: run an untrusted page's JavaScript in a real browser and observe what it does (DOM after execution, redirects, popups,
dialogs, downloads, hidden iframes, overlays, attempts to reach internal addresses). Static HTML analysis never executes code.

**Availability.** Off by default (`HYPER_DYNAMIC=1` turns it on). It needs root/CAP_SYS_ADMIN for Linux namespaces, Playwright + Chromium.
Vercel functions provide none of that, so on the current production site the layer reports `skipped` with the reason; it is meant for a
separate worker host (see `deploy/sandbox/Dockerfile`). If the prerequisites are missing the analysis is refused, never run unisolated.

## What isolates the browser
1. `egress.check_url`: http/https only, ports 80/443/8080/8443, no credentials in URL, every resolved address must be globally routable.
2. `unshare --net --pid --fork --mount-proc --kill-child`: Chromium runs in an EMPTY network namespace (loopback only), its own PID namespace/proc.
   Its only path out is a relay to a unix socket served by the validating egress proxy, which resolves names itself, refuses any non-public
   address (loopback, RFC1918, link-local/169.254.169.254 metadata, CGNAT, ULA, IPv4-mapped/6to4, integer/hex spellings), connects to the address
   it validated (no second DNS lookup = no rebinding) and enforces byte/connection/time budgets. Chromium does no DNS itself (`MAP * ~NOTFOUND`).
3. Fresh profile/work dir per analysis, deleted afterwards; downloads off, no permissions, service workers blocked, popups closed, dialogs dismissed,
   WebRTC non-proxied UDP disabled. Wall-clock timeout kills the whole process group; CPU/file/fd rlimits.

## Tested (tests/test_sandbox.py)
SSRF forms (21 URLs), runner refuses before starting anything, empty-namespace cannot connect to host loopback/host IP, hostile page (fetch/WebSocket/popup/
download/dialog to 127.0.0.1, host IP, 169.254.169.254, 10.0.0.1, [::1], integer host) reaches nothing on the host (a listener saw 0 connections),
CPU-bomb page is killed within the timeout, work dir removed, no browser process left, runtime-built credential form is caught by the dynamic layer.

## Known limits (not claimed away)
* Chromium runs with `--no-sandbox` (required as root in the namespace); the namespaces + proxy are the containment, a browser 0-day could still act as root
  inside the namespace. Run the worker in a container/VM with no secrets, as a non-root user where possible, and no access to the cloud metadata service.
* No cgroup memory limit is applied by the runner itself (use the container's limit); only rlimits and `--max-old-space-size`.
* The browser has a default user agent and no cookies; cloaking kits that serve different content to scanners can still evade it.
