"""Calls a Vercel Sandbox (Firecracker microVM, own kernel) for ONE analysis, then stops it (the stop snapshots the disk).
Run as a subprocess by vbox.py with a minimal environment. Credentials: the site's own OIDC token (VERCEL_OIDC_TOKEN, taken from the
request header the Vercel runtime sets; project and team come from the token itself) or, as a fallback, VERCEL_TOKEN + team + project.
Prints the analysis JSON (or {"status": ...}) on stdout. The URL arrives as argv[1]; nothing from the page ever reaches the app.

First use (or after the 7-day snapshot expired): the sandbox has no browser yet, so this job uploads the in-VM code, starts
`setup.sh` in the background (venv + Playwright Chromium + its system libraries, a few minutes) and answers status "preparing".
Later scans find the ready marker and run the analysis."""
import asyncio
import io
import json
import os
import sys
import tarfile
import time

NAME = os.environ.get("HYPER_VBOX_NAME", "hp-sandbox-lab")
HERE = os.path.dirname(os.path.abspath(__file__))
FILES = ["__init__.py", "egress.py", "runner.py", "worker.py", "cli.py"]

SETUP_SH = r"""#!/bin/bash
# Runs inside the microVM. Everything lives under $HOME so it works whatever the image's user is.
cd "$HOME" || exit 1
trap 'echo $? > "$HOME/.hp_setup_rc"' EXIT
date +%s > .hp_setup_started
python3 -m venv venv && venv/bin/pip install -q playwright requests || exit 2
export PLAYWRIGHT_BROWSERS_PATH="$HOME/pw"
venv/bin/playwright install chromium || exit 3
sudo -n env "PATH=$PATH" "PLAYWRIGHT_BROWSERS_PATH=$PLAYWRIGHT_BROWSERS_PATH" venv/bin/playwright install-deps chromium || exit 4
touch .hp_ready
"""

RUN_SH = r"""#!/bin/bash
export PLAYWRIGHT_BROWSERS_PATH="$HOME/pw" SANDBOX_EXTERNAL_CONTAINMENT=0
cd "$HOME/hp" && exec "$HOME/venv/bin/python" -I "$HOME/hp/hyper/sandbox/cli.py" "$1"
"""


def bundle():
    """tar.gz with the in-VM code (never any secret) + the two scripts."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        def add(name, data, mode=0o644):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = mode
            ti.mtime = int(time.time())
            t.addfile(ti, io.BytesIO(data))
        add("hyper/__init__.py", b"")
        for f in FILES:
            with open(os.path.join(HERE, f), "rb") as fh:
                add("hyper/sandbox/" + f, fh.read())
        add("setup.sh", SETUP_SH.encode(), 0o755)
        add("run.sh", RUN_SH.encode(), 0o755)
    return buf.getvalue()


async def sh(box, script, **kw):
    r = await box.run_command("bash", ["-c", script], capture_output=True, **kw)
    return (r.stdout or b"").decode("utf-8", "replace").strip()


async def main(url):
    from vercel.sandbox import get_or_create_sandbox
    box, _ = await get_or_create_sandbox(name=NAME, resume=True, execution_time_limit=1500)
    keep_running = False
    try:
        if await sh(box, 'test -f "$HOME/.hp_ready" && echo READY') != "READY":
            keep_running = True                                   # the box must stay up while Chromium is being installed
            # RUNNING = started, no exit code yet, younger than 15 min (a pgrep would match its own shell, so a marker file is used)
            state = await sh(box, 'if [ -f "$HOME/.hp_setup_rc" ]; then echo "FAILED rc=$(cat "$HOME/.hp_setup_rc")"; '
                                  'elif [ -f "$HOME/.hp_setup_started" ] && [ $(( $(date +%s) - $(cat "$HOME/.hp_setup_started") )) -lt 900 ]; '
                                  'then echo RUNNING; else echo IDLE; fi')
            if state == "RUNNING":
                return {"status": "preparing", "reason": "المتصفح المعزول ما زال قيد التجهيز داخل الـ Sandbox. أعد الفحص بعد دقيقة."}
            if state.startswith("FAILED"):
                log = (await sh(box, 'tail -c 300 "$HOME/setup.log"'))[-300:]
                await sh(box, 'rm -f "$HOME/.hp_setup_rc" "$HOME/.hp_setup_started"')   # next scan retries from scratch
                return {"status": "error", "reason": f"فشل تجهيز المتصفح داخل الـ Sandbox ({state}): {log}"}
            await box.run_command("bash", ["-c", 'mkdir -p "$HOME/hp" && tar xz -C "$HOME/hp"'], input=bundle(), capture_output=True)
            await sh(box, 'rm -f "$HOME/.hp_setup_rc"; cd "$HOME/hp" && (setsid nohup bash "$HOME/hp/setup.sh" > "$HOME/setup.log" 2>&1 < /dev/null &); sleep 1; echo started')
            return {"status": "preparing", "reason": "بدأ تجهيز المتصفح المعزول داخل الـ Sandbox (مرة واحدة، أقل من دقيقتين). أعد الفحص بعد قليل."}
        # code may be newer than the snapshot: refresh it (a few KB) before every run
        await box.run_command("bash", ["-c", 'mkdir -p "$HOME/hp" && tar xz -C "$HOME/hp"'], input=bundle(), capture_output=True)
        r = await box.run_command("bash", ["-c", 'exec "$HOME/hp/run.sh" "$0"', url], kill_after=60, capture_output=True)
        out = (r.stdout or b"").decode("utf-8", "replace").strip().splitlines()
        return json.loads(out[-1]) if out else {"status": "error", "reason": "empty output from sandbox"}
    finally:
        if not keep_running:
            try:
                await box.stop()
            except Exception:
                pass


if __name__ == "__main__":
    try:
        print(json.dumps(asyncio.run(main(sys.argv[1]))))
    except Exception as e:                                  # never leak credentials or tracebacks into the report
        extra = (" " + str(e.name)) if isinstance(e, ImportError) and getattr(e, "name", None) else ""
        code = (" http " + str(e.status_code)) if getattr(e, "status_code", None) else ""
        print(json.dumps({"status": "error", "reason": "vercel sandbox call failed (" + type(e).__name__ + extra + code + ")"}))
