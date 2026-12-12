"""Dynamic page analysis in an isolated browser. NOT available on Vercel (no browser / namespaces there): `available()` says so
and the scanner then reports the layer as skipped instead of pretending.

Isolation actually applied per analysis (all verified by tests/test_sandbox.py where the host allows it):
  1. URL pre-check (egress.check_url): http(s) only, public addresses only, allowed ports only
  2. `unshare --net --pid --fork --mount-proc`: the browser lives in an EMPTY network namespace (loopback only), its own PID
     namespace and its own /proc. The only path out is a relay -> unix socket -> validating egress proxy that checks every
     connection after DNS resolution (private ranges, loopback, link-local/cloud-metadata, CGNAT are refused) and budgets bytes.
  3. throw-away profile/work dir, deleted afterwards; downloads off, permissions none, service workers blocked, popups closed
  4. wall-clock timeout (whole process group killed), CPU/file-size/open-file rlimits, byte/connection budgets in the proxy
Requires root (or CAP_SYS_ADMIN) for the namespaces; if they are unavailable the analysis is REFUSED, never run unisolated.
"""
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile

from . import egress

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_AV = {}


def available():
    """-> (ok, reason). Checks the pieces once: playwright+chromium, `unshare` with network+pid namespaces."""
    if "v" in _AV:
        return _AV["v"]
    try:
        import playwright  # noqa: F401
    except Exception:
        _AV["v"] = (False, "playwright is not installed"); return _AV["v"]
    try:
        r = subprocess.run(["unshare", "--net", "--pid", "--fork", "--mount-proc", "true"], capture_output=True, timeout=10)
        if r.returncode != 0:
            _AV["v"] = (False, "network/pid namespaces are not permitted here"); return _AV["v"]
    except Exception:
        _AV["v"] = (False, "unshare is not available"); return _AV["v"]
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            if not os.path.exists(p.chromium.executable_path):
                _AV["v"] = (False, "chromium is not installed"); return _AV["v"]
    except Exception:
        _AV["v"] = (False, "chromium is not usable"); return _AV["v"]
    _AV["v"] = (True, "")
    return _AV["v"]


def _limits():
    os.setsid()
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_FSIZE, (200 * 1024 * 1024, 200 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (2048, 2048))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def analyze(url, timeout=25, upstream=None, _test_html=None):
    """-> dict. status: ok | refused | skipped | error. Never raises."""
    test = _test_html is not None and url.startswith("http://sandbox-test.example/")
    ok, why = (True, None) if test else egress.check_url(url)
    if not ok:
        return {"status": "refused", "reason": why}
    av, why = available()
    if not av:
        return {"status": "skipped", "reason": why}
    work = tempfile.mkdtemp(prefix="hp-sbx-")
    sock = os.path.join(work, "egress.sock")
    proxy = egress.EgressProxy(sock, ttl=timeout + 10, upstream=upstream).start()
    if os.geteuid() == 0 and os.environ.get("SANDBOX_EXTERNAL_CONTAINMENT") != "1":
        return {"status": "refused", "reason": "running as root needs SANDBOX_EXTERNAL_CONTAINMENT=1 (the host/container itself must be the sandbox); Chromium's own sandbox cannot run as root"}
    env = {"SANDBOX_EXTERNAL_CONTAINMENT": os.environ.get("SANDBOX_EXTERNAL_CONTAINMENT", "0"), "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": work, "TMPDIR": work, "LANG": "C.UTF-8", "PYTHONPATH": ROOT,
           "PLAYWRIGHT_BROWSERS_PATH": os.environ.get("PLAYWRIGHT_BROWSERS_PATH", os.path.expanduser("~/.cache/ms-playwright"))}
    cmd = ["unshare", "--net", "--pid", "--fork", "--mount-proc", "--kill-child", sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "worker.py"),
           url, sock, work, str(timeout)]
    proc = None
    if test:
        hp = os.path.join(work, "test.html")
        with open(hp, "w", encoding="utf-8") as f:
            f.write(_test_html)
        cmd.append(hp)
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=ROOT, preexec_fn=_limits)
        try:
            out, err = proc.communicate(timeout=timeout + 8)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL); proc.communicate()
            return {"status": "error", "reason": "timeout", "egress": proxy.events[:50]}
        if proc.returncode != 0 or not out:
            return {"status": "error", "reason": "worker failed", "detail": err.decode("utf-8", "ignore")[-300:], "egress": proxy.events[:50]}
        res = json.loads(out)
        res.update(status="ok", egress=proxy.events[:100], egress_blocked=sum(1 for e in proxy.events if not e["allowed"]),
                   bytes=proxy._bytes)
        return res
    except Exception as e:
        return {"status": "error", "reason": type(e).__name__}
    finally:
        if proc and proc.poll() is None:
            try: os.killpg(proc.pid, signal.SIGKILL)
            except OSError: pass
        proxy.stop()
        shutil.rmtree(work, ignore_errors=True)
