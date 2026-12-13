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


COLLECT_SH = r"""#!/bin/bash
echo $$ > "$HOME/collect.pid"; rm -f "$HOME/collect_done"
export PLAYWRIGHT_BROWSERS_PATH="$HOME/pw" SANDBOX_EXTERNAL_CONTAINMENT=0
cd "$HOME/hp"
"$HOME/venv/bin/pip" install -q beautifulsoup4 tldextract >> "$HOME/collect_setup.log" 2>&1
for s in 0 1; do "$HOME/venv/bin/python" -I hyper/sandbox/collect.py queue.tsv "$HOME/out_$s.jsonl" $s 2 >> "$HOME/collect_$s.log" 2>&1 & done
wait; touch "$HOME/collect_done"
"""


def bundle(collect=False):
    """tar.gz with the in-VM code (never any secret) + the two scripts (+ the collection queue when collect=True)."""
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
        if collect:
            add("hyper/analysis/__init__.py", b"")
            for src, dst in (("../analysis/page_features.py", "hyper/analysis/page_features.py"), ("collect.py", "hyper/sandbox/collect.py"),
                             ("../../kb/collect_queue.tsv", "queue.tsv")):
                with open(os.path.join(HERE, src), "rb") as fh:
                    add(dst, fh.read())
            add("collect.sh", COLLECT_SH.encode(), 0o755)
        add("setup.sh", SETUP_SH.encode(), 0o755)
        add("run.sh", RUN_SH.encode(), 0o755)
    return buf.getvalue()


API = "https://api.vercel.com"


def _api(path, token):
    import urllib.request
    req = urllib.request.Request(API + path, headers={"Authorization": "Bearer " + token, "User-Agent": "hyperphish-sandbox"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())


def resolve_credentials():
    """Decide which credentials the SDK will use and make them available through the env vars it reads. Returns a short label (never a secret).
    1) the site's own OIDC token (VERCEL_OIDC_TOKEN): project and team come from the token itself.
    2) an API token + the team/project that token can actually see: the project is looked up by NAME among the teams of the token's own
       account (no copied IDs, so a stale ID from another account can never be used)."""
    if os.environ.get("VERCEL_OIDC_TOKEN"):
        return "oidc"
    token = os.environ.get("VERCEL_TOKEN", "")
    if not token:
        raise RuntimeError("no credentials")
    wanted = os.environ.get("HYPER_PROJECT_NAME", "hyperphish")
    hint = os.environ.get("HYPER_PROJECT_HINT", "")          # the site's own VERCEL_PROJECT_ID when the runtime provides it
    names = [hint, wanted] if hint and hint != wanted else [wanted]
    errs, teams = [], [None]                                  # None = no teamId (a token whose scope is a single project/account)

    def step(label, fn):
        try:
            return fn()
        except Exception as e:
            errs.append(f"{label}:{getattr(e, 'code', type(e).__name__)}")
            return None
    for t in (step("teams", lambda: _api("/v2/teams?limit=100", token)) or {}).get("teams", []):
        teams.append(t["id"])
    d = ((step("user", lambda: _api("/v2/user", token)) or {}).get("user") or {}).get("defaultTeamId")
    if d and d not in teams:
        teams.append(d)
    for tid in teams:
        for nm in names:
            pr = step("project", lambda: _api("/v9/projects/" + nm + (("?teamId=" + tid) if tid else ""), token))
            if pr and pr.get("id"):
                acc = pr.get("accountId") or ""
                team = tid or (acc if acc.startswith("team_") else "")
                if team:
                    os.environ["VERCEL_TEAM_ID"] = team
                os.environ["VERCEL_PROJECT_ID"] = pr["id"]
                return "token"
    raise RuntimeError("project not visible to the token (" + ",".join(sorted(set(errs))) + ")")


async def sh(box, script, **kw):
    r = await box.run_command("bash", ["-c", script], capture_output=True, **kw)
    return (r.stdout or b"").decode("utf-8", "replace").strip()


async def collect(action, a=0, b=40):
    """Dataset collection in its OWN named sandbox (never the one user scans use, which stops itself after every scan)."""
    from datetime import timedelta
    from vercel.sandbox import get_or_create_sandbox
    resolve_credentials()
    box, _ = await get_or_create_sandbox(name=os.environ.get("HYPER_COLLECT_NAME", "hp-collect-lab"), resume=True, execution_time_limit=2700)
    if await sh(box, 'test -f "$HOME/.hp_ready" && echo READY') != "READY":
        state = await sh(box, 'if [ -f "$HOME/.hp_setup_rc" ]; then echo "FAILED rc=$(cat "$HOME/.hp_setup_rc")"; elif [ -f "$HOME/.hp_setup_started" ]; then echo RUNNING; else echo IDLE; fi')
        if state == "IDLE":
            await box.run_command("bash", ["-c", 'mkdir -p "$HOME/hp" && tar xz -C "$HOME/hp"'], input=bundle(True), capture_output=True)
            await sh(box, 'cd "$HOME/hp" && (setsid nohup bash "$HOME/hp/setup.sh" > "$HOME/setup.log" 2>&1 < /dev/null &); sleep 1; echo started')
            state = "STARTED"
        return {"status": "preparing", "setup": state}
    live = await sh(box, 'kill -0 "$(cat "$HOME/collect.pid" 2>/dev/null)" 2>/dev/null && echo RUNNING || echo STOPPED')
    n = await sh(box, 'cat "$HOME"/out_*.jsonl 2>/dev/null | wc -l')
    done = await sh(box, 'test -f "$HOME/collect_done" && echo DONE || echo NOT')
    if action == "start" and live != "RUNNING" and done != "DONE":
        await box.run_command("bash", ["-c", 'mkdir -p "$HOME/hp" && tar xz -C "$HOME/hp"'], input=bundle(True), capture_output=True)
        try:
            await box.extend_execution_time_limit(timedelta(minutes=40))
        except Exception:
            pass
        await sh(box, 'cd "$HOME/hp" && (setsid nohup bash "$HOME/hp/collect.sh" > /dev/null 2>&1 < /dev/null &); sleep 1; echo started')
        live = "STARTED"
    if action == "results":
        text = await sh(box, f'cat "$HOME"/out_*.jsonl 2>/dev/null | sed -n "{int(a) + 1},{int(a) + int(b)}p"')
        return {"status": "ok", "lines": n, "rows": [json.loads(x) for x in text.splitlines() if x.strip()]}
    return {"status": "ok", "collect": live, "done": done == "DONE", "lines": n,
            "tail": await sh(box, 'tail -n 3 "$HOME"/collect_*.log 2>/dev/null | cut -c1-200')}


async def main(url):
    from vercel.sandbox import get_or_create_sandbox
    resolve_credentials()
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
        if sys.argv[1] == "--collect":
            print(json.dumps(asyncio.run(collect(*sys.argv[2:]))))
            sys.exit(0)
        print(json.dumps(asyncio.run(main(sys.argv[1]))))
    except Exception as e:                                  # never leak credentials or tracebacks into the report
        extra = (" " + str(e.name)) if isinstance(e, ImportError) and getattr(e, "name", None) else ""
        if isinstance(e, RuntimeError):
            extra = " " + str(e)[:160]
        code = (" http " + str(e.status_code)) if getattr(e, "status_code", None) else ""
        api = (" code=" + str(e.code)) if getattr(e, "code", None) else ""
        how = "oidc" if os.environ.get("VERCEL_OIDC_TOKEN") else ("token" if os.environ.get("VERCEL_TOKEN") else "none")
        print(json.dumps({"status": "error", "reason": "vercel sandbox call failed (" + type(e).__name__ + extra + code + api + "; credentials=" + how + ")"}))
