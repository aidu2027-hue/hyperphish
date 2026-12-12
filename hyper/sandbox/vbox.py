"""App-side client for the Vercel Sandbox backend (separate microVM per analysis). Credentials live only in server env vars
(HYPER_VBOX_TOKEN / HYPER_VBOX_TEAM / HYPER_VBOX_PROJECT) and are handed to a child process, never to the browser or to scanned pages."""
import json
import os
import subprocess
import sys

from .. import config
from . import egress


def analyze(url, timeout=75):
    ok, why = egress.check_url(url)                          # refuse private / metadata targets before spending a sandbox
    if not ok:
        return {"status": "refused", "reason": why}
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "VERCEL_TOKEN": config.VBOX_TOKEN, "VERCEL_TEAM_ID": config.VBOX_TEAM,
           "VERCEL_PROJECT_ID": config.VBOX_PROJECT, "HYPER_VBOX_NAME": config.VBOX_NAME, "HOME": "/tmp",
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
