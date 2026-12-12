"""App-side client for the Vercel Sandbox backend (separate microVM per analysis). Credentials live only in server env vars
(HYPER_VBOX_TOKEN / HYPER_VBOX_TEAM / HYPER_VBOX_PROJECT) and are handed to a child process, never to the browser or to scanned pages."""
import json
import os
import subprocess
import sys

from .. import config
from . import egress


def _oidc():
    """The site's own Vercel OIDC token (the runtime puts it in a request header). It authorises sandboxes in the SAME project/team the site
    runs in, so no token has to be created, copied or kept anywhere."""
    try:
        from flask import request
        return request.headers.get("x-vercel-oidc-token") or ""
    except Exception:
        return os.environ.get("VERCEL_OIDC_TOKEN", "")


def available():
    return bool(_oidc() or config.VBOX_TOKEN)


def analyze(url, timeout=75):
    ok, why = egress.check_url(url)                          # refuse private / metadata targets before spending a sandbox
    if not ok:
        return {"status": "refused", "reason": why}
    oidc = _oidc()
    # OIDC first (same account as the site by construction); the manual token trio is only a fallback for non-Vercel hosts
    # (the team/project IDs of the token are never taken from config: the job discovers them from the token's own account)
    cred = {"VERCEL_OIDC_TOKEN": oidc} if oidc else {"VERCEL_TOKEN": config.VBOX_TOKEN,
                                                    "HYPER_PROJECT_HINT": os.environ.get("VERCEL_PROJECT_ID", "")}
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **cred, "HYPER_VBOX_NAME": config.VBOX_NAME, "HOME": "/tmp",
           # Vercel's Python runtime keeps the installed packages in directories it adds to sys.path itself (not site-packages),
           # so the child must be handed the same import path; `-I` (which drops PYTHONPATH) was the cause of ModuleNotFoundError.
           "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    flags = ["-P"] if sys.version_info >= (3, 11) else []     # keep this package's own modules (runner.py, ...) off the child's import path
    try:
        p = subprocess.run([sys.executable, *flags, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vbox_job.py"), url],
                           env=env, capture_output=True, timeout=timeout)
        lines = p.stdout.decode("utf-8", "replace").strip().splitlines()
        return json.loads(lines[-1]) if lines else {"status": "error", "reason": "no output from sandbox client"}
    except subprocess.TimeoutExpired:
        return {"status": "error", "reason": "sandbox timed out"}
    except Exception as e:
        return {"status": "error", "reason": "sandbox client failed (" + type(e).__name__ + ")"}


def collect(action, a=0, b=40, timeout=55):
    """Dataset collection control (start / status / results) against the dedicated collection sandbox. Same credential rules as analyze()."""
    if action not in ("start", "status", "results"):
        return {"status": "error", "reason": "bad action"}
    oidc = _oidc()
    cred = {"VERCEL_OIDC_TOKEN": oidc} if oidc else {"VERCEL_TOKEN": config.VBOX_TOKEN, "HYPER_PROJECT_HINT": os.environ.get("VERCEL_PROJECT_ID", "")}
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **cred, "HOME": "/tmp", "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    flags = ["-P"] if sys.version_info >= (3, 11) else []
    try:
        p = subprocess.run([sys.executable, *flags, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vbox_job.py"), "--collect", action,
                            str(int(a)), str(max(1, min(int(b), 60)))], env=env, capture_output=True, timeout=timeout)
        lines = p.stdout.decode("utf-8", "replace").strip().splitlines()
        return json.loads(lines[-1]) if lines else {"status": "error", "reason": "no output"}
    except subprocess.TimeoutExpired:
        return {"status": "error", "reason": "timed out"}
    except Exception as e:
        return {"status": "error", "reason": type(e).__name__}
