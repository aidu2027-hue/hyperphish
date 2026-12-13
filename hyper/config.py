"""Paths and settings. Secrets come from .env (never from code) and are never printed."""

import json
import os
import secrets as _secrets

APP_VERSION = "3.0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTANCE = ("/tmp/hyper-instance" if os.environ.get("VERCEL") == "1"           # serverless: only /tmp is writable
            else os.path.join(ROOT, "instance"))  # local data: DB, screenshots, secrets (git-ignored)
if os.environ.get("VERCEL") == "1":
    os.environ.setdefault("TLDEXTRACT_CACHE", "/tmp/tldextract")
DB_PATH = os.path.join(INSTANCE, "hyper.db")
SHOTS_DIR = os.path.join(INSTANCE, "screenshots")
os.makedirs(SHOTS_DIR, exist_ok=True)


def _ensure_gitignore():
    gi = os.path.join(ROOT, ".gitignore")
    lines = open(gi, encoding="utf-8").read().splitlines() if os.path.exists(gi) else []
    need = [x for x in (".env", "instance/", "__pycache__/", "venv/") if x not in lines]
    if need:
        with open(gi, "a", encoding="utf-8") as f:
            f.write(("\n" if lines and lines[-1] else "") + "\n".join(need) + "\n")


def _load_env():
    for name in (".env", ".env.txt"):
        path = os.path.join(ROOT, name)
        if os.path.exists(path):
            for line in open(path, encoding="utf-8-sig"):
                if "=" in line and not line.strip().startswith("#"):
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
            return name
    return None


try:
    _ensure_gitignore()
except OSError:
    pass
ENV_FILE = _load_env()

VT_KEY_NAMES = ("VT_API_KEY", "VIRUSTOTAL_API_KEY", "VIRUS_TOTAL_API_KEY", "API_KEY")
VT_API_KEY = next((os.environ[n].strip() for n in VT_KEY_NAMES if os.environ.get(n, "").strip()), "")

# feature switches (can be set in .env)
DYNAMIC_ENABLED = os.environ.get("HYPER_DYNAMIC_ENABLED", "0") == "1"      # JavaScript execution layer: disabled; verdicts use the static HTML analysis
DYNAMIC_ANALYSIS = os.environ.get("HYPER_DYNAMIC", "0") == "1"        # needs the isolated browser (hyper/sandbox); off on Vercel
SANDBOX_URL = os.environ.get("HYPER_SANDBOX_URL", "").rstrip("/")            # external sandbox worker (hyper/sandbox/service.py)
SANDBOX_TOKEN = os.environ.get("HYPER_SANDBOX_TOKEN", "")                      # shared secret, only ever sent server-to-server
VBOX_TOKEN = os.environ.get("HYPER_VBOX_TOKEN", "")                          # Vercel access token of the team that owns the sandbox (server-side only)
VBOX_TEAM = os.environ.get("HYPER_VBOX_TEAM", "")
VBOX_PROJECT = os.environ.get("HYPER_VBOX_PROJECT", "")
VBOX_NAME = os.environ.get("HYPER_VBOX_NAME", "hp-sandbox-lab")
DYNAMIC_TIMEOUT = int(os.environ.get("HYPER_DYNAMIC_TIMEOUT", "25"))
USE_BERT = os.environ.get("HYPER_USE_BERT", "0") == "1"           # pre-trained BERT is heavy on 8 GB RAM
AUTO_INCIDENT = os.environ.get("HYPER_AUTO_INCIDENT", "1") == "1"  # Dangerous scan -> incident
SCREENSHOTS = os.environ.get("HYPER_SCREENSHOTS", "0") == "1"      # local headless screenshot: OFF by default (not isolated)
SERVERLESS = os.environ.get("VERCEL") == "1"                         # Vercel: read-only disk except /tmp
PUBLIC = os.environ.get("HYPER_PUBLIC", "1" if SERVERLESS else "0") == "1"                # internet deployment: no setup page, secure cookies
GUESTS = os.environ.get("HYPER_GUESTS", "1") == "1"                # one-click demo accounts (isolated sandbox DB each)
SITE_URL = (os.environ.get("HYPER_SITE_URL") or (f"https://{os.environ['VERCEL_PROJECT_PRODUCTION_URL']}"
            if os.environ.get("VERCEL_PROJECT_PRODUCTION_URL") else "")).rstrip("/")          # public https address (sitemap / canonical)
GOOGLE_VERIFY = os.environ.get("GOOGLE_SITE_VERIFICATION", "")       # Search Console meta-tag token
DEMO_DIR = os.path.join(INSTANCE, "demo")


def secret(name):
    """A random secret kept in instance/secrets.json (created once, git-ignored).
    With the remote database it is kept in the database, so every serverless instance shares it."""
    if os.environ.get(name):
        return os.environ[name]
    if os.environ.get("TURSO_DATABASE_URL") and os.environ.get("TURSO_AUTH_TOKEN"):
        from . import db
        return db.kv_get_or_set("secret:" + name, lambda: _secrets.token_urlsafe(32))
    path = os.path.join(INSTANCE, "secrets.json")
    data = {}
    if os.path.exists(path):
        try:
            data = json.load(open(path, encoding="utf-8"))
        except ValueError:
            data = {}
    if name not in data:
        data[name] = _secrets.token_urlsafe(32)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    return os.environ.get(name) or data[name]


def api_key():
    return os.environ.get("HYPER_API_KEY") or secret("HYPER_API_KEY")
