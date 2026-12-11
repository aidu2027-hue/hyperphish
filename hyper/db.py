"""SQLite storage. One file: instance/hyper.db (git-ignored)."""

import json
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone

from . import config, remote_db

_LOCK = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    url TEXT NOT NULL,
    host TEXT, reg_domain TEXT, ip TEXT,
    verdict TEXT, score INTEGER,
    source TEXT DEFAULT 'manual',
    duration_ms INTEGER,
    layers TEXT,          -- JSON: url, content, infra, vt, intel, visual, intent
    evidence TEXT,        -- JSON list: observed facts
    summary TEXT,         -- JSON list: how the decision was made
    fingerprint TEXT,     -- page structure hash (campaigns)
    screenshot TEXT,      -- file name in instance/screenshots
    incident_id INTEGER
);
CREATE INDEX IF NOT EXISTS ix_scans_created ON scans(created_at);
CREATE INDEX IF NOT EXISTS ix_scans_domain ON scans(reg_domain);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    title TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL,
    category TEXT, assignee TEXT, description TEXT,
    scan_id INTEGER
);
CREATE TABLE IF NOT EXISTS incident_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL, created_at TEXT NOT NULL,
    author TEXT, text TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL, value TEXT NOT NULL, source TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, tags TEXT,
    UNIQUE(type, value, source)
);
CREATE INDEX IF NOT EXISTS ix_iocs_value ON iocs(value);
CREATE TABLE IF NOT EXISTS feed_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT,
    status TEXT, total INTEGER, added INTEGER, error TEXT
);
CREATE TABLE IF NOT EXISTS emails (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, user TEXT,
    subject TEXT, sender TEXT, from_domain TEXT, verdict TEXT, score INTEGER, result TEXT, incident_id INTEGER
);
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, user TEXT, source TEXT,
    filename TEXT, size INTEGER, sha256 TEXT, ftype TEXT, verdict TEXT, score INTEGER, result TEXT, incident_id INTEGER
);
CREATE INDEX IF NOT EXISTS ix_files_sha ON files(sha256);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, full_name TEXT, pw_hash TEXT NOT NULL,
    role TEXT NOT NULL, active INTEGER DEFAULT 1, created_at TEXT NOT NULL, last_login TEXT
);
CREATE TABLE IF NOT EXISTS users_backup (
    user_id INTEGER PRIMARY KEY, username TEXT, email TEXT, full_name TEXT, pw_hash TEXT, role TEXT, active INTEGER,
    created_at TEXT, saved_at TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, user TEXT, action TEXT, target TEXT
);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, token_hash TEXT NOT NULL,
    created_at TEXT NOT NULL, used INTEGER DEFAULT 0
)
"""

JSON_COLS = ("layers", "evidence", "summary", "result")
INCIDENT_STATUSES = ("New", "Investigating", "Contained", "Resolved", "False Positive")
SEVERITIES = ("Critical", "High", "Medium", "Low")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


MAIN_ONLY = re.compile(r"\b(users|users_backup|audit|iocs|feed_runs|kv|password_resets)\b", re.I)
TENANT = re.compile(r"\b(scans|incidents|incident_notes|emails|files)\b")
_READY = set()
REMOTE = remote_db.enabled()


def _tenant_prefix():
    """On the remote database each demo account gets its own tables (d<id>_scans, ...) instead of its own file."""
    try:
        from flask import g, has_request_context
        if has_request_context() and g.get("db_prefix"):
            return g.db_prefix
    except ImportError:
        pass
    return ""


def _remote(sql):
    pre = "" if MAIN_ONLY.search(sql or "") else _tenant_prefix()
    key = "remote:" + pre
    if key not in _READY:
        schema = SCHEMA if not pre else ";".join(
            st for st in SCHEMA.split(";") if TENANT.search(st) and not MAIN_ONLY.search(st))
        con = remote_db.Connection()
        con.executescript(TENANT.sub(lambda m: pre + m.group(1), schema) if pre else schema)
        _READY.add(key)
    return remote_db.Connection(), pre


class _Prefixed:
    def __init__(self, con, pre):
        self.con, self.pre = con, pre

    def execute(self, sql, args=()):
        return self.con.execute(TENANT.sub(lambda m: self.pre + m.group(1), sql) if self.pre else sql, args)

    def executescript(self, script):
        return self.con.executescript(script)

    def commit(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def drop_tenant(prefix):
    if REMOTE and prefix:
        remote_db.pipeline([(f"DROP TABLE IF EXISTS {prefix}{t}", ()) for t in
                            ("incident_notes", "incidents", "scans", "emails", "files")])


def path_for(sql=""):
    """Demo users work in their own sandbox database; users / audit / threat-intel always live in the main one."""
    if sql and MAIN_ONLY.search(sql):
        return config.DB_PATH
    try:
        from flask import g, has_request_context
        if has_request_context() and g.get("db_path"):
            return g.db_path
    except ImportError:
        pass
    return config.DB_PATH


def connect(sql=""):
    if REMOTE:
        con, pre = _remote(sql)
        return _Prefixed(con, pre)
    path = path_for(sql)
    if path not in _READY:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with sqlite3.connect(path, timeout=30) as c:
            c.executescript(SCHEMA)
        _READY.add(path)
    con = sqlite3.connect(path, timeout=30, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    return con


def _migrate(con):
    """Add columns introduced after the first release (safe to run many times)."""
    cols = {r["name"] for r in con.execute("PRAGMA table_info(users)").fetchall()}
    if "email" not in cols:
        con.execute("ALTER TABLE users ADD COLUMN email TEXT")
    con.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_users_email ON users(email)")


_BACKFILL = ("INSERT OR IGNORE INTO users_backup(user_id,username,email,full_name,pw_hash,role,active,created_at,saved_at) "
             "SELECT id,username,email,full_name,pw_hash,role,active,created_at,? FROM users")


def init():
    if REMOTE:
        _READY.discard("remote:")
        with connect("users") as con:
            _migrate(con)
            try:
                con.execute(_BACKFILL, (now(),))   # insert-only: accounts that exist now are copied once
            except Exception:
                pass                               # the safety copy must never stop the site from starting
        return
    _READY.discard(config.DB_PATH)
    with _LOCK, connect() as con:
        con.executescript(SCHEMA)
        _migrate(con)
        try:
            con.execute(_BACKFILL, (now(),))
        except sqlite3.Error:
            pass
        con.commit()


def _row(r):
    if r is None:
        return None
    d = dict(r)
    for c in JSON_COLS:
        if c in d and isinstance(d[c], str):
            try:
                d[c] = json.loads(d[c])
            except ValueError:
                pass
    return d


def query(sql, args=()):
    with connect(sql) as con:
        return [_row(r) for r in con.execute(sql, args).fetchall()]


def one(sql, args=()):
    with connect(sql) as con:
        return _row(con.execute(sql, args).fetchone())


def execute(sql, args=()):
    with _LOCK, connect(sql) as con:
        cur = con.execute(sql, args)
        con.commit()
        return cur.lastrowid


# ---------- scans
def save_scan(s):
    return execute(
        "INSERT INTO scans(created_at,url,host,reg_domain,ip,verdict,score,source,duration_ms,layers,evidence,"
        "summary,fingerprint,screenshot) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (now(), s["url"], s.get("host"), s.get("reg_domain"), s.get("ip"), s["verdict"], s["score"],
         s.get("source", "manual"), s.get("duration_ms"), json.dumps(s["layers"]), json.dumps(s["evidence"]),
         json.dumps(s["summary"]), s.get("fingerprint"), s.get("screenshot")))


def get_scan(scan_id):
    return one("SELECT * FROM scans WHERE id=?", (scan_id,))


# ---------- incidents
def create_incident(title, severity, category="", description="", scan_id=None, assignee=""):
    t = now()
    iid = execute("INSERT INTO incidents(created_at,updated_at,title,severity,status,category,assignee,description,"
                  "scan_id) VALUES(?,?,?,?,?,?,?,?,?)",
                  (t, t, title, severity, "New", category, assignee, description, scan_id))
    if scan_id:
        execute("UPDATE scans SET incident_id=? WHERE id=?", (iid, scan_id))
    add_note(iid, "system", f"Incident created ({severity}).")
    return iid


def update_incident(iid, **fields):
    allowed = {k: v for k, v in fields.items() if k in ("status", "severity", "assignee", "title", "description")}
    if "status" in allowed and allowed["status"] not in INCIDENT_STATUSES:
        raise ValueError("bad status")
    if "severity" in allowed and allowed["severity"] not in SEVERITIES:
        raise ValueError("bad severity")
    if not allowed:
        return
    sets = ", ".join(f"{k}=?" for k in allowed)
    execute(f"UPDATE incidents SET {sets}, updated_at=? WHERE id=?", (*allowed.values(), now(), iid))
    add_note(iid, "system", "Updated: " + ", ".join(f"{k} = {v}" for k, v in allowed.items()))


def add_note(iid, author, text):
    execute("INSERT INTO incident_notes(incident_id,created_at,author,text) VALUES(?,?,?,?)",
            (iid, now(), author, text))


# ---------- IOCs
def upsert_iocs(rows, source):
    """rows: iterable of (type, value, tags). Returns how many were new."""
    t, added = now(), 0
    if REMOTE:                                   # batched: one HTTPS round trip per 300 IOCs
        rows = list(rows)
        before = one("SELECT COUNT(*) n FROM iocs")["n"]
        for i in range(0, len(rows), 300):
            remote_db.pipeline([("INSERT INTO iocs(type,value,source,first_seen,last_seen,tags) VALUES(?,?,?,?,?,?) "
                                 "ON CONFLICT(type,value,source) DO UPDATE SET last_seen=excluded.last_seen",
                                 (typ, value, source, t, t, tags)) for typ, value, tags in rows[i:i + 300]])
        return one("SELECT COUNT(*) n FROM iocs")["n"] - before
    with _LOCK, connect("iocs") as con:
        for typ, value, tags in rows:
            cur = con.execute("INSERT OR IGNORE INTO iocs(type,value,source,first_seen,last_seen,tags) "
                              "VALUES(?,?,?,?,?,?)", (typ, value, source, t, t, tags))
            if cur.rowcount:
                added += 1
            else:
                con.execute("UPDATE iocs SET last_seen=? WHERE type=? AND value=? AND source=?",
                            (t, typ, value, source))
        con.commit()
    return added


ROLES = ("admin", "analyst", "viewer", "user", "demo")
ISOLATED_ROLES = ("user", "demo")   # self-registered and guest accounts work in their own data space


def backup_user(uid):
    """Insert-only safety copy of an account (kept even if the row in `users` is ever lost). Never raises."""
    try:
        execute("INSERT OR REPLACE INTO users_backup(user_id,username,email,full_name,pw_hash,role,active,created_at,saved_at) "
                "SELECT id,username,email,full_name,pw_hash,role,active,created_at,? FROM users WHERE id=?", (now(), uid))
    except Exception:
        pass


def audit(user, action, target=""):
    execute("INSERT INTO audit(created_at,user,action,target) VALUES(?,?,?,?)", (now(), user or "system", action,
                                                                               str(target)[:300]))


def save_json_row(table, fields):
    fields = dict(fields)
    if "result" in fields:
        fields["result"] = json.dumps(fields["result"], ensure_ascii=False, default=str)
    cols = ",".join(fields)
    return execute(f"INSERT INTO {table}(created_at,{cols}) VALUES(?,{','.join('?' * len(fields))})",
                   (now(), *fields.values()))


def kv_get_or_set(key, factory):
    """Shared secret/value stored in the database (stable across serverless instances)."""
    row = one("SELECT v FROM kv WHERE k=?", (key,))
    if row:
        return row["v"]
    execute("INSERT OR IGNORE INTO kv(k,v) VALUES(?,?)", (key, factory()))
    return one("SELECT v FROM kv WHERE k=?", (key,))["v"]
