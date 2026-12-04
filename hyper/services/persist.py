"""Durable storage for free hosting (Render free web services have no permanent disk).

The SQLite databases are copied (consistent sqlite backup) to a PRIVATE GitHub repository every few minutes and
on shutdown, and downloaded again when the server starts — the same GitHub account that holds the code, so no
extra service is needed. Enabled when the environment has GITHUB_TOKEN and HYPER_DATA_REPO ("owner/hyperphish-data").
"""

import atexit
import base64
import glob
import hashlib
import json
import os
import signal
import sqlite3
import tempfile
import threading
import time
import urllib.error
import urllib.request

from .. import config

REPO = os.environ.get("HYPER_DATA_REPO", "")
TOKEN = os.environ.get("GITHUB_TOKEN", "")
EVERY_S = int(os.environ.get("HYPER_PERSIST_MINUTES", "2")) * 60
API = "https://api.github.com"
_last, _sha = {}, {}
_lock = threading.Lock()


def enabled():
    return bool(REPO and TOKEN)


def _call(method, path, body=None, raw=False):
    req = urllib.request.Request(API + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None)
    req.add_header("Authorization", f"Bearer {TOKEN}")
    req.add_header("Accept", "application/vnd.github.raw" if raw else "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
            return r.status, (data if raw else json.loads(data or b"null"))
    except urllib.error.HTTPError as e:
        return e.code, None


def _remote_files():
    out = {}
    for folder in ("", "demo"):
        st, items = _call("GET", f"/repos/{REPO}/contents/{folder}")
        for it in items or [] if st == 200 else []:
            if it.get("type") == "file" and (it["name"].endswith(".db") or it["name"] == "secrets.json"):
                out[it["path"]] = it["sha"]
    return out


def restore():
    if not enabled():
        return "disabled"
    os.makedirs(config.DEMO_DIR, exist_ok=True)
    n = 0
    for path, sha in _remote_files().items():
        st, data = _call("GET", f"/repos/{REPO}/contents/{path}", raw=True)
        if st == 200 and data:
            local = os.path.join(config.INSTANCE, *path.split("/"))
            with open(local, "wb") as f:
                f.write(data)
            _sha[path] = sha
            _last[local] = _digest(local)
            n += 1
    return f"restored {n} file(s)"


def _files():
    out = glob.glob(os.path.join(config.INSTANCE, "*.db")) + glob.glob(os.path.join(config.DEMO_DIR, "*.db"))
    s = os.path.join(config.INSTANCE, "secrets.json")
    return out + ([s] if os.path.exists(s) else [])


def _digest(path):
    h = hashlib.md5()
    for p in (path, path + "-wal"):
        if os.path.exists(p):
            st = os.stat(p)
            h.update(f"{st.st_size}:{st.st_mtime_ns}".encode())
    return h.hexdigest()


def backup():
    if not enabled():
        return 0
    with _lock:
        changed = [p for p in _files() if _last.get(p) != _digest(p)]
        done = 0
        for p in changed:
            rel = os.path.relpath(p, config.INSTANCE).replace(os.sep, "/")
            if p.endswith(".db"):
                fd, tmp = tempfile.mkstemp(suffix=".db")
                os.close(fd)
                src, out = sqlite3.connect(p), sqlite3.connect(tmp)
                src.backup(out)
                src.close()
                out.close()
                with open(tmp, "rb") as f:
                    data = f.read()
                os.remove(tmp)
            else:
                data = open(p, "rb").read()
            if rel not in _sha:
                _sha.update(_remote_files())
            body = {"message": f"backup {rel} {time.strftime('%Y-%m-%d %H:%M')}",
                    "content": base64.b64encode(data).decode()}
            if rel in _sha:
                body["sha"] = _sha[rel]
            st, r = _call("PUT", f"/repos/{REPO}/contents/{rel}", body)
            if st in (200, 201):
                _sha[rel] = r["content"]["sha"]
                _last[p] = _digest(p)
                done += 1
            elif st == 409:                      # stale sha: refresh and retry next round
                _sha.pop(rel, None)
        return done


def start():
    if not enabled():
        return

    def loop():
        while True:
            time.sleep(EVERY_S)
            try:
                backup()
            except Exception as e:
                print("persist: backup failed:", type(e).__name__)

    threading.Thread(target=loop, name="persist", daemon=True).start()
    atexit.register(_safe_backup)
    try:
        prev = signal.getsignal(signal.SIGTERM)

        def on_term(sig, frame):
            _safe_backup()
            if callable(prev):
                prev(sig, frame)
            raise SystemExit(0)
        signal.signal(signal.SIGTERM, on_term)
    except ValueError:          # not in the main thread
        pass


def _safe_backup():
    try:
        backup()
    except Exception as e:
        print("persist: final backup failed:", type(e).__name__)
