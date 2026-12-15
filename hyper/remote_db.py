"""Turso (libSQL, SQLite-compatible) over HTTPS — used on serverless hosting where there is no permanent disk.

Same SQL dialect as the local SQLite file, so the rest of the code does not change. Enabled when
TURSO_DATABASE_URL and TURSO_AUTH_TOKEN are set (the Vercel ↔ Turso integration sets both automatically).
"""

import base64
import os

import requests

# HYPER_DB_URL / HYPER_DB_TOKEN pin ONE permanent database. The Vercel<->Turso integration injects TURSO_* variables that
# point to a fresh per-deployment branch ("dpl-..."), which silently empties the site (users, scans, sessions) at every
# deploy, so the pinned pair wins whenever it is set.
PINNED = bool(os.environ.get("HYPER_DB_URL") and os.environ.get("HYPER_DB_TOKEN"))
URL = (os.environ.get("HYPER_DB_URL") if PINNED else os.environ.get("TURSO_DATABASE_URL", "")).replace("libsql://", "https://").rstrip("/")
TOKEN = os.environ.get("HYPER_DB_TOKEN") if PINNED else os.environ.get("TURSO_AUTH_TOKEN", "")
_S = requests.Session()


def enabled():
    return bool(URL and TOKEN)


def _arg(v):
    if v is None:
        return {"type": "null"}
    if isinstance(v, bool):
        return {"type": "integer", "value": str(int(v))}
    if isinstance(v, int):
        return {"type": "integer", "value": str(v)}
    if isinstance(v, float):
        return {"type": "float", "value": v}
    if isinstance(v, (bytes, bytearray)):
        return {"type": "blob", "base64": base64.b64encode(bytes(v)).decode()}
    return {"type": "text", "value": str(v)}


def _val(c):
    t = c.get("type")
    if t == "null":
        return None
    if t == "integer":
        return int(c["value"])
    if t == "float":
        return float(c["value"])
    if t == "blob":
        return base64.b64decode(c.get("base64", ""))
    return c.get("value")


class RemoteError(Exception):
    pass


def pipeline(statements):
    """statements: list of (sql, args). Returns one result dict per statement."""
    reqs = [{"type": "execute", "stmt": {"sql": s, "args": [_arg(a) for a in (args or ())], "want_rows": True}}
            for s, args in statements] + [{"type": "close"}]
    r = _S.post(URL + "/v2/pipeline", json={"requests": reqs}, timeout=60,
                headers={"Authorization": f"Bearer {TOKEN}"})
    if r.status_code != 200:
        raise RemoteError(f"database HTTP {r.status_code}: {r.text[:200]}")
    out = []
    for res in r.json()["results"][:-1]:
        if res.get("type") != "ok":
            raise RemoteError((res.get("error") or {}).get("message", "database error"))
        out.append(res["response"]["result"])
    return out


class Row(dict):
    """dict that also supports row[0] like sqlite3.Row."""
    def __init__(self, cols, vals):
        super().__init__(zip(cols, vals))
        self._vals = vals

    def __getitem__(self, k):
        return self._vals[k] if isinstance(k, int) else super().__getitem__(k)


class Cursor:
    def __init__(self, result):
        cols = [c["name"] for c in result.get("cols", [])]
        self._rows = [Row(cols, [_val(c) for c in row]) for row in result.get("rows", [])]
        self.rowcount = result.get("affected_row_count", 0)
        lr = result.get("last_insert_rowid")
        self.lastrowid = int(lr) if lr is not None else None

    def fetchall(self):
        return self._rows

    def fetchone(self):
        return self._rows[0] if self._rows else None


class Connection:
    """Tiny sqlite3.Connection look-alike (each statement is sent at once; commit is a no-op)."""
    def execute(self, sql, args=()):
        return Cursor(pipeline([(sql, args)])[0])

    def executescript(self, script):
        stmts = [s.strip() for s in script.split(";") if s.strip()]
        if stmts:
            pipeline([(s, ()) for s in stmts])

    def commit(self):
        pass

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False
