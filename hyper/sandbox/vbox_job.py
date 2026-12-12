"""Calls a throw-away Vercel Sandbox (Firecracker microVM, own kernel) for ONE analysis, then stops it.
Run as a subprocess by vbox.py with a minimal environment: VERCEL_TOKEN, VERCEL_TEAM_ID, VERCEL_PROJECT_ID (+ HYPER_VBOX_NAME).
Prints the analysis JSON (or {"status": "error", "reason": ...}) on stdout. The URL arrives as argv[1]; nothing from the page ever reaches the app."""
import asyncio
import json
import os
import sys

NAME = os.environ.get("HYPER_VBOX_NAME", "hp-sandbox-lab")
HOME = "/home/ubuntu/hp"
PY = "/home/ubuntu/venv/bin/python"


async def main(url):
    from vercel.sandbox import get_or_create_sandbox
    box, _ = await get_or_create_sandbox(name=NAME, resume=True)
    try:
        r = await box.run_command(PY, ["-I", HOME + "/hyper/sandbox/cli.py", url],
                                  env={"PLAYWRIGHT_BROWSERS_PATH": "/opt/pw", "SANDBOX_EXTERNAL_CONTAINMENT": "0", "HOME": "/home/ubuntu"},
                                  cwd=HOME, kill_after=60, capture_output=True)
        out = (r.stdout or b"").decode("utf-8", "replace").strip().splitlines()
        return json.loads(out[-1]) if out else {"status": "error", "reason": "empty output from sandbox"}
    finally:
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
