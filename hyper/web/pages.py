"""HTML pages of the platform."""

import json
import os
import sys
from urllib.parse import urlparse

from flask import (Blueprint, Response, abort, flash, g, jsonify, redirect, render_template, request, url_for)

from .. import config, db
from ..analysis import content_model, infra, url_layer
from ..analysis import intent as intent_an
from ..services import feeds, graph, intake, reports, scanner

bp = Blueprint("pages", __name__)

NAV = [  # (group, endpoint, label, icon, badge_key)
    ("الرئيسية", "overview", "لوحة التحكم", "grid", "alerts"),
    ("التحليل", "scan", "فحص الروابط", "link", None),
    ("التحليل", "content", "تحليل المحتوى والسلوك", "code", None),
    ("التحليل", "visual", "التحليل البصري", "eye", None),
    ("التحليل", "email", "تحليل البريد", "mail", None),
    ("التحليل", "qr", "تحليل QR", "qr", None),
    ("التحليل", "files", "تحليل الملفات", "file", None),
    ("الاستخبارات", "intel", "استخبارات التهديدات", "radar", None),
    ("الاستخبارات", "infra_page", "البنية التحتية", "server", None),
    ("الاستخبارات", "campaigns", "الحملات", "layers", None),
    ("الاستخبارات", "graph_page", "خريطة التهديدات", "share", None),
    ("العمليات", "incidents", "الحوادث", "alert", "incidents"),
    ("العمليات", "hunt", "صيد التهديدات", "target", None),
    ("العمليات", "analyst", "المساعد الأمني الذكي", "spark", None),
    ("العمليات", "reports_page", "التقارير", "doc", None),
    ("النظام", "lab", "مختبر النماذج", "cpu", None),
    ("النظام", "users", "المستخدمون والصلاحيات", "users", None),
    ("النظام", "settings", "الإعدادات", "gear", None),
]
AR = {"Dangerous": "خطير", "Suspicious": "مشبوه", "Safe": "آمن", "Unknown": "أدلة غير كافية",
      "Critical": "حرجة", "High": "عالية", "Medium": "متوسطة", "Low": "منخفضة",
      "New": "جديدة", "Investigating": "قيد التحقيق", "Contained": "تم الاحتواء", "Resolved": "تم الحل",
      "False Positive": "إنذار كاذب", "phishing": "تصيد", "legit": "سليم", "unknown": "غير متأكد",
      "critical": "حرج", "high": "عالٍ", "medium": "متوسط", "low": "منخفض", "info": "معلومة",
      "url": "الرابط", "page": "الصفحة", "infra": "البنية التحتية", "infrastructure": "البنية التحتية",
      "threat_intel": "الاستخبارات", "email": "البريد", "file": "الملف", "lookalike": "تقليد الدومين",
      "manual": "يدوي", "api": "API", "email_src": "بريد", "qr": "QR", "pass": "نجح", "fail": "فشل",
      "softfail": "فشل جزئي", "neutral": "محايد", "none": "غير موجود", "permerror": "خطأ دائم", "unverifiable": "تعذّر التقييم"}
URL_EVIDENCE_AR = {
    "is_ip": "المضيف عنوان IP وليس اسم دومين.",
    "has_at": "الرابط يحتوي على '@' قبل المضيف، وهذا قد يخفي الوجهة الحقيقية.",
    "has_punycode": "المضيف يستخدم punycode (xn--) الذي قد يقلّد حروفًا أخرى.",
    "brand_not_owner": "يظهر اسم علامة تجارية معروفة، لكن الموقع ليس ملكًا لها.",
    "is_hosting_platform": "الموقع صفحة فرعية على منصة استضافة مشتركة.",
    "has_port": "الرابط يستخدم منفذًا (port) صريحًا.",
    "credential_words_in_host": "اسم المضيف يحتوي على كلمات دخول (login, verify, account...).",
}
FACTOR_AR = {
    "url_len": "طول الرابط", "host_len": "طول اسم المضيف", "path_len": "طول المسار", "query_len": "طول الاستعلام",
    "n_subdomains": "عدد النطاقات الفرعية", "host_dots": "النقاط في المضيف", "host_hyphens": "الشرطات في المضيف",
    "host_digits": "الأرقام في المضيف", "host_digit_ratio": "نسبة الأرقام في المضيف", "host_entropy": "عشوائية اسم المضيف",
    "reg_label_len": "طول اسم الموقع", "suffix_len": "طول الامتداد", "suffix_common": "امتداد شائع (.com/.org)",
    "is_ip": "المضيف عنوان IP", "has_port": "منفذ صريح", "has_punycode": "punycode (حروف متشابهة)",
    "is_hosting_platform": "منصة استضافة مشتركة", "path_depth": "عمق المسار", "path_digits": "الأرقام في المسار",
    "path_digit_ratio": "نسبة الأرقام في المسار", "path_has_file_ext": "المسار ينتهي بملف (.php/.html)",
    "path_double_slash": "'//' داخل المسار", "n_query_params": "عدد المعاملات", "n_special": "الرموز الخاصة",
    "has_at": "'@' قبل المضيف", "pct_encoded": "حروف مُرمّزة %", "host_kw_hits": "كلمات دخول في المضيف",
    "path_kw_hits": "كلمات دخول في المسار", "brand_not_owner": "اسم علامة يستخدمه غير مالكها",
    "n_tokens": "عدد الكلمات في الرابط", "longest_token": "أطول كلمة في الرابط",
}
ICONS = {}


@bp.app_template_filter("ar")
def ar_filter(v):
    return AR.get(v, v) if isinstance(v, str) else v


@bp.app_template_filter("ev_ar")
def ev_ar(e):
    if e.get("type") in URL_EVIDENCE_AR and e.get("observed_in") == "url":
        return URL_EVIDENCE_AR[e["type"]]
    if e.get("type") == "domain_reputation":
        return "الدومين المسجّل ضمن أشهر المواقع عالميًا (قائمة Tranco) — معلومة فقط: الشهرة لا تجعل الموقع آمنًا."
    return e.get("description", "")


@bp.app_template_filter("factor_ar")
def factor_ar(f):
    if f.get("feature") == "char_ngram":
        return f"نمط حروف «{f.get('value')}»"
    return FACTOR_AR.get(f.get("feature"), f.get("factor"))


@bp.app_context_processor
def nav():
    badges = {}
    if g.get("user"):
        try:
            badges = {"incidents": db.one("SELECT COUNT(*) n FROM incidents WHERE status IN ('New','Investigating','Contained')")["n"],
                      "alerts": reports.alerts_count()}
        except Exception:
            badges = {}
    return {"NAV": NAV, "BADGES": badges}


def _u():
    return (g.get("user") or {}).get("username", "system")


def _page(n=50):
    try:
        return max(1, min(int(request.args.get("limit", n)), 500))
    except ValueError:
        return n


# ------------------------------------------------------------------ overview
@bp.route("/")
def landing():
    if g.get("user"):
        return redirect(url_for("pages.overview"))
    return render_template("landing.html", model=url_layer.model_info(), lab=content_model.lab_metadata(),
                           guests=config.GUESTS, site=config.SITE_URL, verify=config.GOOGLE_VERIFY)


@bp.route("/favicon.ico")
def favicon():
    return redirect("/static/favicon.svg", code=302)


@bp.route("/healthz")
def healthz():
    out = {"status": "ok", "db": "turso" if db.REMOTE else "sqlite"}
    try:                      # non-secret persistence diagnostics: does the database survive a new deployment?
        import hashlib
        from ..remote_db import URL
        out["db_fingerprint"] = hashlib.sha256(URL.encode()).hexdigest()[:8] if URL else None
        out["db_epoch"] = db.kv_get_or_set("diag:epoch", db.now)
        from urllib.parse import urlparse
        out["db_name"] = (urlparse(URL).hostname or "").split(".")[0] or None      # database name only, no token
        from ..remote_db import PINNED
        out["db_pinned"] = PINNED
        out["db_per_deployment"] = (out["db_name"] or "").startswith("dpl-") and not PINNED      # data is lost at every deploy
        out["vercel_env"] = os.environ.get("VERCEL_ENV")
        out["commit"] = (os.environ.get("VERCEL_GIT_COMMIT_SHA") or "")[:7] or None
    except Exception:
        out["db_epoch"] = None
    return out


_CRON = {"t": 0}


@bp.route("/cron/feeds")
def cron_feeds():
    """Daily threat-feed refresh (Vercel Cron). Harmless if called by anyone: at most once per hour."""
    import time as _t
    from datetime import datetime, timedelta, timezone
    if _t.time() - _CRON["t"] < 3600:
        return {"status": "skipped"}
    # The in-memory guard is per serverless instance; the shared database makes the one-hour limit global.
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    try:
        recent = db.one("SELECT 1 AS x FROM feed_runs WHERE started_at>? LIMIT 1", (cutoff,))
    except Exception:
        recent = None
    if recent:
        _CRON["t"] = _t.time()
        return {"status": "skipped"}
    _CRON["t"] = _t.time()
    return {k: feeds.refresh(k).get("status") for k in list(feeds.FEEDS)}


@bp.route("/settings/import", methods=["POST"])
def import_backup():
    """Admin: merge a backup of the local database (instance/hyper.db) into this server's database."""
    if (g.get("user") or {}).get("role") != "admin":
        abort(403)
    data, name = _upload("db")
    if not data or not data.startswith(b"SQLite format 3"):
        flash("ارفع ملف قاعدة بيانات SQLite صحيح (hyper.db).", "error")
        return redirect(url_for("pages.settings"))
    import sqlite3
    import tempfile
    fd, tmp = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    with open(tmp, "wb") as f:
        f.write(data)
    src = sqlite3.connect(tmp)
    src.row_factory = sqlite3.Row
    counts = {}
    names = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for table in ("users", "scans", "incidents", "incident_notes", "emails", "files", "iocs", "feed_runs", "audit"):
        if table not in names:
            continue
        rows = [dict(r) for r in src.execute(f"SELECT * FROM {table}")]
        before = db.one(f"SELECT COUNT(*) n FROM {table}")["n"]
        for r in rows:
            if table == "users":
                if db.one("SELECT 1 x FROM users WHERE username=?", (r["username"],)):
                    continue
                r.pop("id", None)            # ids of accounts are not linked to anything: never collide with existing ones
            cols = list(r)
            db.execute(f"INSERT OR IGNORE INTO {table}({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
                       tuple(r[c] for c in cols))
        counts[table] = db.one(f"SELECT COUNT(*) n FROM {table}")["n"] - before
    src.close()
    os.remove(tmp)
    db.audit(_u(), "استيراد نسخة احتياطية", str(counts))
    flash("تم الاستيراد: " + "، ".join(f"{k} {v}" for k, v in counts.items()), "ok")
    return redirect(url_for("pages.settings"))


@bp.route("/robots.txt")
def robots():
    body = "User-agent: *\nAllow: /$\nDisallow: /\n"
    if config.SITE_URL:
        body += f"Sitemap: {config.SITE_URL}/sitemap.xml\n"
    return Response(body, mimetype="text/plain")


@bp.route("/sitemap.xml")
def sitemap():
    base = config.SITE_URL or request.url_root.rstrip("/")
    xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
           f"<url><loc>{base}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url></urlset>")
    return Response(xml, mimetype="application/xml")


_QUOTA = {}


def _quota():
    """Demo accounts: at most 30 analyses per hour (protects the free VirusTotal quota)."""
    u = g.get("user") or {}
    if u.get("role") not in ("demo", "user"):
        return True
    now = __import__("time").time()
    q = [t for t in _QUOTA.get(u["id"], []) if now - t < 3600]
    if len(q) >= 30:
        flash("الحساب التجريبي وصل للحد (30 تحليل في الساعة). حاول لاحقًا.", "error")
        return False
    _QUOTA[u["id"]] = q + [now]
    return True


@bp.route("/lab")
def lab():
    return render_template("lab.html", active="lab", c=content_model.lab_metadata(), url=url_layer.model_info(),
                           c2=content_model.lab_metadata_v2())


@bp.route("/dashboard")
def overview():
    return render_template("overview.html", active="overview", o=reports.overview(),
                           model=url_layer.model_info(), campaigns=len(graph.campaigns()))


# ------------------------------------------------------------------ scanning
@bp.route("/scan", methods=["GET", "POST"])
def scan():
    if request.method == "POST" and not _quota():
        return redirect(url_for("pages.scan"))
    if request.method == "POST":
        raw = request.form.get("url", "")
        try:
            full = request.form.get("full") == "1"           # the full form has checkboxes; quick scan does not
            rec = scanner.scan(raw, source=request.form.get("source") if request.form.get("source") in ("qr",) else "manual",
                               with_vt=("vt" in request.form) if full else True,
                               with_infra=("infra" in request.form) if full else True)
            db.audit(_u(), "فحص رابط", rec["url"])
        except ValueError as e:
            flash(str(e), "error")
            return redirect(url_for("pages.scan"))
        return redirect(url_for("pages.url_detail", scan_id=rec["id"]))
    recent = db.query("SELECT id,created_at,url,verdict,score FROM scans ORDER BY id DESC LIMIT ?", (_page(25),))
    return render_template("scan.html", active="scan", recent=recent)


@bp.route("/url/<int:scan_id>")
def url_detail(scan_id):
    s = db.get_scan(scan_id) or abort(404)
    from ..services import url_view
    return render_template("url_detail.html", active="scan", s=s, V=url_view.build(s))


@bp.route("/scan/<int:scan_id>")
def scan_detail(scan_id):
    s = db.get_scan(scan_id) or abort(404)
    inc = db.one("SELECT * FROM incidents WHERE id=?", (s["incident_id"],)) if s.get("incident_id") else None
    return render_template("scan_detail.html", active="scan", s=s, L=s["layers"], inc=inc)


@bp.route("/scan/<int:scan_id>/incident", methods=["POST"])
def scan_to_incident(scan_id):
    s = db.get_scan(scan_id) or abort(404)
    if s.get("incident_id"):
        return redirect(url_for("pages.incident_detail", iid=s["incident_id"]))
    labels = intent_an.goals(s["layers"].get("intent"))
    sev = request.form.get("severity", "High" if s["verdict"] == "Dangerous" else "Medium")
    iid = db.create_incident(f"رابط {AR.get(s['verdict'], s['verdict'])}: {s['host']}", sev,
                             labels[0]["name"] if labels else "تصيد",
                             f"فتحه المحلل {_u()} من الفحص #{scan_id} (الدرجة {s['score']}).", scan_id)
    db.audit(_u(), "فتح حادثة", f"#{iid}")
    return redirect(url_for("pages.incident_detail", iid=iid))


# ------------------------------------------------------------------ layers
@bp.route("/content", methods=["GET", "POST"])
def content():
    if request.method == "POST":                     # page-content analysis has its OWN result page (not the URL-analysis page)
        if not _quota():
            return redirect(url_for("pages.content"))
        try:
            rec = scanner.scan(request.form.get("url", ""), source="content", with_vt=False, with_infra=True)
            db.audit(_u(), "تحليل محتوى صفحة", rec["url"])
        except ValueError as e:
            flash(str(e), "error")
            return redirect(url_for("pages.content"))
        return redirect(url_for("pages.content_detail", scan_id=rec["id"]))
    rows = db.query("SELECT id,created_at,url,verdict,score,layers FROM scans ORDER BY id DESC LIMIT ?", (_page(),))
    return render_template("content.html", active="content", rows=rows)


@bp.route("/content/<int:scan_id>")
def content_detail(scan_id):
    s = db.get_scan(scan_id) or abort(404)
    from ..services import url_view
    c = s["layers"].get("content") or {}
    V = dict(url_view.build(s))
    G = url_view.content_gauge(c)
    from ..analysis import assess
    A = assess.assess(s["layers"])                 # recomputed from the stored layers, so older scans are interpreted by the current engine
    return render_template("content_detail.html", active="content", s=s, L=s["layers"], c=c, G=G, V=V,
                           LV={k: v[0] for k, v in url_view.LEVELS.items()}, A=A)


@bp.route("/visual")
def visual():
    return render_template("visual.html", active="visual")


@bp.route("/infra")
def infra_page():
    q = (request.args.get("q") or "").strip()
    result = None
    if q:
        url = scanner.normalize(q)
        if not url:
            flash("أدخل دومين أو رابط.", "error")
        else:
            host = urlparse(url).hostname
            reg = scanner._finder()(host)[0] or host
            result = {"host": host, "reg": reg, **infra.analyze(host, reg, urlparse(url).scheme)}
            if request.args.get("ct"):
                result["ct"] = infra.ct_lookup(reg)
    rows = db.query("SELECT id,created_at,host,reg_domain,ip,verdict,layers FROM scans ORDER BY id DESC LIMIT 30")
    return render_template("infra.html", active="infra", q=q, r=result, rows=rows)


# ------------------------------------------------------------------ threat intel
@bp.route("/intel")
def intel():
    q = (request.args.get("q") or "").strip()
    sql, args = "SELECT * FROM iocs", ()
    if q:
        sql, args = "SELECT * FROM iocs WHERE value LIKE ?", (f"%{q}%",)
    iocs = db.query(sql + " ORDER BY last_seen DESC, id DESC LIMIT ?", (*args, _page(100)))
    return render_template("intel.html", active="intel", st=feeds.stats(), iocs=iocs, q=q,
                           sources=list(feeds.FEEDS))


@bp.route("/intel/refresh/<source>", methods=["POST"])
def intel_refresh(source):
    if source == "local":
        r = feeds.import_local()
        flash(f"تم استيراد {r['added']} مؤشر جديد من {r['files']} ملف OpenPhish محلي.", "ok")
    elif source in feeds.FEEDS:
        r = feeds.refresh(source)
        flash(f"{source}: {r['status']} — {r.get('added', 0)} جديد من {r.get('total', 0)}"
              + (f" ({r['error']})" if r.get("error") else ""), "ok" if r["status"] == "ok" else "error")
    else:
        abort(404)
    return redirect(url_for("pages.intel"))


# ------------------------------------------------------------------ campaigns + graph
@bp.route("/campaigns")
def campaigns():
    return render_template("campaigns.html", active="campaigns", groups=graph.campaigns())


@bp.route("/graph")
def graph_page():
    return render_template("graph.html", active="graph")


@bp.route("/graph.json")
def graph_json():
    return jsonify(graph.graph(_page(150)))


# ------------------------------------------------------------------ incidents
@bp.route("/incidents")
def incidents():
    status = request.args.get("status", "open")
    if status == "open":
        rows = db.query("SELECT * FROM incidents WHERE status IN ('New','Investigating','Contained') "
                        "ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END,"
                        " id DESC")
    else:
        rows = db.query("SELECT * FROM incidents ORDER BY id DESC LIMIT 300")
    return render_template("incidents.html", active="incidents", rows=rows, status=status,
                           statuses=db.INCIDENT_STATUSES, severities=db.SEVERITIES)


@bp.route("/incidents/new", methods=["POST"])
def incident_new():
    title = (request.form.get("title") or "").strip()
    if not title:
        flash("العنوان مطلوب.", "error")
        return redirect(url_for("pages.incidents"))
    iid = db.create_incident(title, request.form.get("severity", "Medium"), request.form.get("category", ""),
                             request.form.get("description", ""))
    return redirect(url_for("pages.incident_detail", iid=iid))


@bp.route("/incidents/<int:iid>", methods=["GET", "POST"])
def incident_detail(iid):
    inc = db.one("SELECT * FROM incidents WHERE id=?", (iid,)) or abort(404)
    if request.method == "POST":
        try:
            db.update_incident(iid, status=request.form.get("status") or inc["status"],
                               severity=request.form.get("severity") or inc["severity"],
                               assignee=request.form.get("assignee", inc["assignee"] or ""))
        except ValueError as e:
            flash(str(e), "error")
        note = (request.form.get("note") or "").strip()
        if note:
            db.add_note(iid, _u(), note)
        db.audit(_u(), "تحديث حادثة", f"#{iid}")
        return redirect(url_for("pages.incident_detail", iid=iid))
    notes = db.query("SELECT * FROM incident_notes WHERE incident_id=? ORDER BY id", (iid,))
    scan_rec = db.get_scan(inc["scan_id"]) if inc["scan_id"] else None
    return render_template("incident_detail.html", active="incidents", inc=inc, notes=notes, s=scan_rec,
                           statuses=db.INCIDENT_STATUSES, severities=db.SEVERITIES)


@bp.route("/analyst/llm-check", methods=["POST"])
def analyst_llm_check():
    """Admin: test the Gemini connection from the deployed server (the key never leaves the server and is never shown)."""
    if (g.get("user") or {}).get("role") != "admin":
        abort(403)
    from ..services import assistant as _a
    return jsonify(_a.llm_check())


# ------------------------------------------------------------------ analyst
@bp.route("/analyst")
def analyst():
    from ..services import assistant
    sid = request.args.get("scan", type=int)
    eid = request.args.get("email", type=int)
    fid = request.args.get("file", type=int)
    report = s = ctx = item = None
    if sid:
        s = db.get_scan(sid) or abort(404)
        report = reports.analyst_report(s)
        ctx = assistant.scan_context(s)
        item = {"kind": "scan", "id": sid, "label": f"فحص رابط #{sid}", "verdict": s["verdict"], "title": s["url"],
                "link": url_for("pages.scan_detail", scan_id=sid)}
    elif eid:
        e = db.one("SELECT * FROM emails WHERE id=?", (eid,)) or abort(404)
        ctx = assistant.email_context(e)
        item = {"kind": "email", "id": eid, "label": f"تحليل بريد #{eid}", "verdict": e["verdict"],
                "title": e["subject"] or e["sender"], "link": url_for("pages.email_detail", eid=eid)}
    elif fid:
        f = db.one("SELECT * FROM files WHERE id=?", (fid,)) or abort(404)
        ctx = assistant.file_context(f)
        item = {"kind": "file", "id": fid, "label": f"تحليل ملف #{fid}", "verdict": f["verdict"],
                "title": f["filename"], "link": url_for("pages.file_detail", fid=fid)}
    question = (request.args.get("ask") or request.args.get("q") or request.args.get("kb") or "").strip()
    qa = None
    if question:
        qa = {"q": question[:500], **assistant.ask(question, ctx, user=(g.get("user") or {}).get("username", ""))}
    risky = db.query("SELECT id,url,verdict,score FROM scans ORDER BY (verdict='Dangerous') DESC, id DESC LIMIT 25")
    emails = db.query("SELECT id,subject,sender,verdict FROM emails ORDER BY id DESC LIMIT 10")
    files_ = db.query("SELECT id,filename,verdict FROM files ORDER BY id DESC LIMIT 10")
    return render_template("analyst.html", active="analyst", report=report, s=s, item=item, risky=risky, emails=emails,
                           files=files_, qa=qa, llm=assistant.status())


# ------------------------------------------------------------------ reports + exports
@bp.route("/reports")
def reports_page():
    rows = db.query("SELECT id,created_at,url,verdict,score FROM scans ORDER BY id DESC LIMIT ?", (_page(100),))
    return render_template("reports.html", active="reports", rows=rows)


@bp.route("/reports/scan/<int:scan_id>")
def report_scan(scan_id):
    s = db.get_scan(scan_id) or abort(404)
    return render_template("report_print.html", s=s, L=s["layers"], a=reports.analyst_report(s))


@bp.route("/export/<fmt>")
def export(fmt):
    sid = request.args.get("scan", type=int)
    scans = [db.get_scan(sid)] if sid else db.query("SELECT * FROM scans ORDER BY id DESC LIMIT 2000")
    scans = [s for s in scans if s]
    if fmt == "stix":
        body, mime, name = json.dumps(reports.stix_bundle(scans), indent=2), "application/json", "hyper_iocs_stix.json"
    elif fmt == "csv":
        body, mime, name = reports.ioc_csv(scans), "text/csv", "hyper_iocs.csv"
    else:
        abort(404)
    return Response(body, mimetype=mime, headers={"Content-Disposition": f"attachment; filename={name}"})


# ------------------------------------------------------------------ settings
@bp.route("/settings")
def settings():
    return render_template("settings.html", db_remote=db.REMOTE, active="settings", model=url_layer.model_info(),
                           vt=bool(config.VT_API_KEY), env_file=config.ENV_FILE, bert=config.USE_BERT,
                           auto=config.AUTO_INCIDENT, llm=reports.ollama_available(), api_key=config.api_key(),
                           db_path=config.DB_PATH)


# ------------------------------------------------------------------ e-mail / files / QR
MAX_UPLOAD = 20 * 1024 * 1024


def _upload(field):
    f = request.files.get(field)
    if not f or not f.filename:
        return None, None
    data = f.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        flash("الملف أكبر من 20 ميجابايت.", "error")
        return None, None
    return data, f.filename


@bp.route("/email", methods=["GET", "POST"])
def email():
    if request.method == "POST" and not _quota():
        return redirect(url_for("pages.email"))
    if request.method == "POST":
        data, name = _upload("eml")
        if data is None and request.form.get("raw"):
            data, name = request.form["raw"].encode("utf-8", "ignore"), "pasted.eml"
        if not data:
            flash("ارفع ملف ‎.eml أو الصق نص الرسالة كاملًا مع الترويسات.", "error")
            return redirect(url_for("pages.email"))
        eid = intake.email(data, _u(), scan_links="links" in request.form, with_vt="vt" in request.form)
        db.audit(_u(), "تحليل بريد", f"#{eid}")
        return redirect(url_for("pages.email_detail", eid=eid))
    rows = db.query("SELECT id,created_at,subject,sender,verdict,score FROM emails ORDER BY id DESC LIMIT 50")
    return render_template("email.html", active="email", rows=rows)


@bp.route("/email/<int:eid>")
def email_detail(eid):
    e = db.one("SELECT * FROM emails WHERE id=?", (eid,)) or abort(404)
    return render_template("email_detail.html", active="email", e=e, r=e["result"])


@bp.route("/files", methods=["GET", "POST"])
def files():
    if request.method == "POST" and not _quota():
        return redirect(url_for("pages.files"))
    if request.method == "POST":
        data, name = _upload("file")
        if not data:
            flash("اختر ملفًا لتحليله.", "error")
            return redirect(url_for("pages.files"))
        fid = intake.file(data, name, _u())
        db.audit(_u(), "تحليل ملف", name)
        return redirect(url_for("pages.file_detail", fid=fid))
    rows = db.query("SELECT id,created_at,filename,ftype,size,verdict,score,sha256 FROM files ORDER BY id DESC LIMIT 50")
    return render_template("files.html", active="files", rows=rows)


@bp.route("/files/<int:fid>")
def file_detail(fid):
    f = db.one("SELECT * FROM files WHERE id=?", (fid,)) or abort(404)
    return render_template("file_detail.html", active="files", f=f, r=f["result"])


@bp.route("/qr", methods=["GET", "POST"])
def qr():
    res = None
    if request.method == "POST":
        data, name = _upload("image")
        if not data:
            flash("اختر صورة تحتوي رمز QR.", "error")
            return redirect(url_for("pages.qr"))
        from ..analysis import qr as qr_an
        res = qr_an.analyze_image(data)
        res["filename"] = os.path.basename(name or "image")[:120]
        from ..services import url_view
        scanned = 0
        order = {"Safe": 0, "Unknown": 1, "Suspicious": 2, "Dangerous": 3}
        for code in res.get("codes", []):
            code["gauge"] = url_view.qr_gauge(code.get("analysis"))
            urls = (code.get("analysis") or {}).get("urls") or []
            if urls and scanned < 2:                 # the link hidden in the picture goes through the full engine at once (at most 2 per image)
                scanned += 1
                try:
                    rec = scanner.scan(urls[0], source="qr", with_vt=True, with_infra=True)
                    code["scan"] = {"id": rec["id"], "url": rec["url"], "verdict": rec["verdict"], "score": rec["score"],
                                    "intent": (rec.get("layers") or {}).get("intent")}
                    # "Unknown" on the pre-scan gauge only meant "link not scanned yet"; once scanned it is not evidence.
                    pre = code["gauge"]["level"]
                    lvl = rec["verdict"] if pre == "Unknown" else max(rec["verdict"], pre, key=lambda v: order.get(v, 1))
                    code["gauge"] = {"level": lvl, "score": rec["score"] if (lvl == rec["verdict"]) else max(rec["score"], code["gauge"]["score"]), "label": url_view.LEVELS[lvl][0]}
                except Exception as e:                # a failed scan must not hide the decoded payload
                    code["scan_error"] = type(e).__name__
        db.audit(_u(), "تحليل صورة QR", res["filename"])
    rows = db.query("SELECT id,created_at,url,verdict,score FROM scans WHERE source='qr' ORDER BY id DESC LIMIT 30")
    return render_template("qr.html", active="qr", rows=rows, res=res)


# ------------------------------------------------------------------ threat hunting
@bp.route("/hunt")
def hunt():
    a = request.args
    where, args = ["1=1"], []
    if a.get("q"):
        where.append("(url LIKE ? OR host LIKE ?)")
        args += [f"%{a['q']}%"] * 2
    if a.get("ip"):
        where.append("ip = ?")
        args.append(a["ip"].strip())
    if a.get("verdict"):
        where.append("verdict = ?")
        args.append(a["verdict"])
    if a.get("evidence"):
        where.append("evidence LIKE ?")
        args.append(f'%"type": "{a["evidence"]}"%')
    if a.get("fp"):
        where.append("fingerprint = ?")
        args.append(a["fp"])
    if a.get("source"):
        where.append("source = ?")
        args.append(a["source"])
    if a.get("since"):
        where.append("created_at >= ?")
        args.append(a["since"])
    rows = db.query(f"SELECT id,created_at,url,host,reg_domain,ip,verdict,score,source,fingerprint FROM scans "
                    f"WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT 300", tuple(args)) if len(where) > 1 else []
    ev_types = sorted({e["type"] for r in db.query("SELECT evidence FROM scans ORDER BY id DESC LIMIT 500")
                       for e in (r["evidence"] or [])})
    iocs = db.query("SELECT * FROM iocs WHERE value LIKE ? LIMIT 50", (f"%{a['q']}%",)) if a.get("q") else []
    return render_template("hunt.html", active="hunt", rows=rows, ev_types=ev_types, a=a, iocs=iocs,
                           searched=len(where) > 1)


@bp.route("/live.json")
def live_json():
    return jsonify(reports.live())
