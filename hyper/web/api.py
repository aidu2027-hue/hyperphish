"""REST API v1. Every call needs the header X-API-Key (shown on the Settings page).
Scans are rate-limited per client (10 per minute)."""

import hmac
import time
from collections import defaultdict, deque

from flask import Blueprint, jsonify, request

from .. import config, db
from ..services import graph, intake, reports, scanner

bp = Blueprint("api", __name__)
_RATE = defaultdict(deque)
SCANS_PER_MINUTE = 10


@bp.before_request
def _auth():
    if request.method == "OPTIONS":            # CORS pre-flight from the browser extension
        return "", 204
    key = request.headers.get("X-API-Key", "")
    if not hmac.compare_digest(key, config.api_key()):
        return jsonify(error="missing or wrong X-API-Key"), 401


def _limited(client):
    q, now = _RATE[client], time.time()
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= SCANS_PER_MINUTE:
        return True
    q.append(now)
    return False


def _public(s):
    return {k: s[k] for k in ("id", "created_at", "url", "host", "reg_domain", "ip", "verdict", "score",
                              "duration_ms", "evidence", "summary", "incident_id") if k in s} | {
        "layers": {k: v for k, v in (s.get("layers") or {}).items()}}


@bp.post("/scan")
def api_scan():
    if _limited(request.remote_addr or "?"):
        return jsonify(error=f"rate limit: {SCANS_PER_MINUTE} scans per minute"), 429
    body = request.get_json(silent=True) or {}
    try:
        rec = scanner.scan(body.get("url", ""), source="api", with_vt=body.get("virustotal", True))
    except ValueError as e:
        return jsonify(error=str(e)), 400
    return jsonify(_public(db.get_scan(rec["id"]))), 201


@bp.get("/scans")
def api_scans():
    lim = max(1, min(request.args.get("limit", 50, type=int), 500))
    return jsonify(db.query("SELECT id,created_at,url,verdict,score FROM scans ORDER BY id DESC LIMIT ?", (lim,)))


@bp.get("/scans/<int:sid>")
def api_scan_get(sid):
    s = db.get_scan(sid)
    return (jsonify(_public(s)), 200) if s else (jsonify(error="not found"), 404)


@bp.get("/incidents")
def api_incidents():
    lim = max(1, min(request.args.get("limit", 500, type=int), 500))
    return jsonify(db.query("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (lim,)))


@bp.post("/incidents")
def api_incident_new():
    b = request.get_json(silent=True) or {}
    if not b.get("title"):
        return jsonify(error="title required"), 400
    if b.get("severity", "Medium") not in db.SEVERITIES:
        return jsonify(error=f"severity must be one of {db.SEVERITIES}"), 400
    iid = db.create_incident(b["title"], b.get("severity", "Medium"), b.get("category", ""), b.get("description", ""),
                             b.get("scan_id"))
    return jsonify(db.one("SELECT * FROM incidents WHERE id=?", (iid,))), 201


@bp.patch("/incidents/<int:iid>")
def api_incident_update(iid):
    if not db.one("SELECT id FROM incidents WHERE id=?", (iid,)):
        return jsonify(error="not found"), 404
    b = request.get_json(silent=True) or {}
    try:
        db.update_incident(iid, **b)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    if b.get("note"):
        db.add_note(iid, b.get("author", "api"), b["note"])
    return jsonify(db.one("SELECT * FROM incidents WHERE id=?", (iid,)))


@bp.get("/iocs")
def api_iocs():
    q = request.args.get("q", "")
    lim = max(1, min(request.args.get("limit", 500, type=int), 500))
    return jsonify(db.query("SELECT type,value,source,first_seen,last_seen FROM iocs WHERE value LIKE ? "
                            "ORDER BY last_seen DESC LIMIT ?", (f"%{q}%", lim)))


@bp.get("/stats")
def api_stats():
    o = reports.overview()
    o.pop("recent", None)
    return jsonify(o)


@bp.get("/campaigns")
def api_campaigns():
    return jsonify(graph.campaigns())


@bp.get("/export/stix")
def api_stix():
    return jsonify(reports.stix_bundle(db.query("SELECT * FROM scans ORDER BY id DESC LIMIT 2000")))


@bp.route("/email", methods=["POST"])
def api_email():
    f = request.files.get("eml")
    if not f:
        return jsonify(error="send the .eml file as multipart field 'eml'"), 400
    if _limited(request.remote_addr or "?"):
        return jsonify(error="rate limit"), 429
    eid = intake.email(f.read(20 * 1024 * 1024), "api", scan_links=request.args.get("links", "1") == "1")
    e = db.one("SELECT * FROM emails WHERE id=?", (eid,))
    return jsonify(id=eid, verdict=e["verdict"], score=e["score"], result=e["result"]), 201


@bp.route("/file", methods=["POST"])
def api_file():
    f = request.files.get("file")
    if not f:
        return jsonify(error="send the file as multipart field 'file'"), 400
    fid = intake.file(f.read(20 * 1024 * 1024), f.filename, "api", source="api")
    r = db.one("SELECT * FROM files WHERE id=?", (fid,))
    return jsonify(id=fid, verdict=r["verdict"], score=r["score"], result=r["result"]), 201
