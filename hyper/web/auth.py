"""Users, roles and login (session based). The REST API keeps its own X-API-Key."""

import functools
import os
import secrets
import time

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .. import config, db

bp = Blueprint("auth", __name__)
ROLE_AR = {"admin": "مدير النظام", "analyst": "محلل أمني", "viewer": "مشاهد", "demo": "حساب تجريبي"}
RANK = {"viewer": 0, "demo": 1, "analyst": 1, "admin": 2}
OPEN_ENDPOINTS = {"auth.login", "auth.setup", "auth.guest", "static", "pages.landing", "pages.robots", "pages.sitemap", "pages.healthz", "pages.cron_feeds"}
DEMO_BLOCKED = {"auth.users", "pages.intel_refresh"}      # demo accounts cannot touch shared data
_FAILS, _GUEST_IPS = {}, {}
GUEST_TTL_H = 24


def _bootstrap_admin():
    """Internet deployment: the first admin comes from environment variables, never from an open page."""
    pw, user = os.environ.get("ADMIN_PASSWORD", ""), os.environ.get("ADMIN_USERNAME", "admin")
    if len(pw) >= 10 and not db.one("SELECT 1 x FROM users WHERE role='admin' LIMIT 1"):
        db.execute("INSERT INTO users(username,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?)",
                   (user, "مدير النظام", generate_password_hash(pw), "admin", db.now()))
        db.audit("system", "إنشاء حساب المدير من متغيرات البيئة", user)


def _cleanup_guests():
    old = db.query("SELECT id FROM users WHERE username LIKE 'guest-%' AND created_at < datetime('now', ?)",
                   (f"-{GUEST_TTL_H} hours",))
    for u in old:
        db.execute("DELETE FROM users WHERE id=?", (u["id"],))
        db.drop_tenant(f"d{u['id']}_")
        try:
            os.remove(os.path.join(config.DEMO_DIR, f"u{u['id']}.db"))
        except OSError:
            pass


def current_user():
    uid = session.get("uid")
    return db.one("SELECT id,username,full_name,role,active FROM users WHERE id=? AND active=1", (uid,)) if uid else None


def require(role):
    """Decorator: the logged-in user needs at least this role."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            u = g.get("user")
            if not u or RANK.get(u["role"], -1) < RANK[role]:
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


def can(role):
    u = g.get("user")
    return bool(u and RANK.get(u["role"], -1) >= RANK[role])


def init_app(app):
    _bootstrap_admin()

    @app.before_request
    def _gate():
        if request.blueprint == "api" or request.endpoint in OPEN_ENDPOINTS or request.endpoint is None:
            if request.endpoint in OPEN_ENDPOINTS and request.endpoint != "static":
                g.user = current_user()
            return None
        if app.config.get("AUTH_DISABLED"):
            g.user = {"id": 0, "username": "test", "full_name": "Test", "role": "admin", "active": 1}
            return None
        if not db.one("SELECT 1 x FROM users LIMIT 1") and not config.PUBLIC:
            return redirect(url_for("auth.setup"))
        g.user = current_user()
        if not g.user:
            return redirect(url_for("auth.login", next=request.full_path if request.method == "GET" else None))
        if g.user["role"] == "demo":
            g.db_path = os.path.join(config.DEMO_DIR, f"u{g.user['id']}.db")
            g.db_prefix = f"d{g.user['id']}_"
            if request.endpoint in DEMO_BLOCKED:
                abort(403)
        # viewers can read everything but cannot change anything
        if request.method == "POST" and g.user["role"] == "viewer" and request.endpoint not in ("auth.logout",):
            abort(403)
        return None

    @app.context_processor
    def _user_ctx():
        return {"me": g.get("user"), "can": can, "ROLE_AR": ROLE_AR}


@bp.route("/guest", methods=["POST"])
def guest():
    """One click demo: a temporary account with its own empty sandbox database (deleted after 24 h)."""
    if not config.GUESTS:
        abort(404)
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "?").split(",")[0].strip()
    recent = [t for t in _GUEST_IPS.get(ip, []) if time.time() - t < 3600]
    if len(recent) >= 5:
        flash("تم إنشاء عدد كبير من الحسابات التجريبية من جهازك. حاول بعد ساعة.", "error")
        return redirect(url_for("auth.login"))
    _GUEST_IPS[ip] = recent + [time.time()]
    _cleanup_guests()
    name = "guest-" + secrets.token_hex(3)
    uid = db.execute("INSERT INTO users(username,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?)",
                     (name, "زائر تجريبي", generate_password_hash(secrets.token_urlsafe(24)), "demo", db.now()))
    db.audit(name, "دخول تجريبي", ip)
    session.clear()
    session["uid"] = uid
    flash("أهلًا بك في النسخة التجريبية: كل ما تفحصه محفوظ في مساحة خاصة بك فقط وتُحذف بعد 24 ساعة.", "ok")
    return redirect(url_for("pages.overview"))


@bp.route("/setup", methods=["GET", "POST"])
def setup():
    if config.PUBLIC or db.one("SELECT 1 x FROM users LIMIT 1"):
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        u, p = (request.form.get("username") or "").strip(), request.form.get("password") or ""
        if len(u) < 3 or len(p) < 8:
            flash("اسم المستخدم 3 أحرف على الأقل وكلمة المرور 8 أحرف على الأقل.", "error")
        else:
            db.execute("INSERT INTO users(username,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?)",
                       (u, request.form.get("full_name") or u, generate_password_hash(p), "admin", db.now()))
            db.audit(u, "إنشاء حساب المدير الأول")
            flash("تم إنشاء حساب المدير. سجّل الدخول الآن.", "ok")
            return redirect(url_for("auth.login"))
    return render_template("auth.html", mode="setup")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.remote_addr or "?"
        fails = [t for t in _FAILS.get(ip, []) if time.time() - t < 300]
        if len(fails) >= 8:
            flash("محاولات كثيرة خاطئة. حاول بعد 5 دقائق.", "error")
            return render_template("auth.html", mode="login"), 429
        u = db.one("SELECT * FROM users WHERE username=? AND active=1", ((request.form.get("username") or "").strip(),))
        if u and check_password_hash(u["pw_hash"], request.form.get("password") or ""):
            session.clear()
            session["uid"] = u["id"]
            session.permanent = True
            db.execute("UPDATE users SET last_login=? WHERE id=?", (db.now(), u["id"]))
            db.audit(u["username"], "تسجيل دخول")
            nxt = request.args.get("next") or ""
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") and nxt != "/?" else url_for("pages.overview"))
        _FAILS[ip] = fails + [time.time()]
        db.audit((request.form.get("username") or "")[:40], "محاولة دخول فاشلة", ip)
        flash("اسم المستخدم أو كلمة المرور غير صحيحة.", "error")
    return render_template("auth.html", mode="login", guests=config.GUESTS)


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/users", methods=["GET", "POST"])
@require("admin")
def users():
    if request.method == "POST":
        act = request.form.get("action")
        if act == "create":
            u, p, role = (request.form.get("username") or "").strip(), request.form.get("password") or "", request.form.get("role")
            if len(u) < 3 or len(p) < 8 or role not in db.ROLES:
                flash("بيانات غير صالحة (كلمة المرور 8 أحرف على الأقل).", "error")
            elif db.one("SELECT 1 x FROM users WHERE username=?", (u,)):
                flash("اسم المستخدم موجود بالفعل.", "error")
            else:
                db.execute("INSERT INTO users(username,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?)",
                           (u, request.form.get("full_name") or u, generate_password_hash(p), role, db.now()))
                db.audit(g.user["username"], "إضافة مستخدم", f"{u} ({role})")
                flash(f"تمت إضافة المستخدم {u}.", "ok")
        elif act in ("role", "toggle", "reset"):
            uid = request.form.get("uid", type=int)
            target = db.one("SELECT * FROM users WHERE id=?", (uid,)) or abort(404)
            if target["id"] == g.user["id"] and act != "reset":
                flash("لا يمكنك تعديل صلاحياتك أو تعطيل حسابك بنفسك.", "error")
            elif act == "role" and request.form.get("role") in db.ROLES:
                db.execute("UPDATE users SET role=? WHERE id=?", (request.form["role"], uid))
                db.audit(g.user["username"], "تغيير صلاحية", f"{target['username']} → {request.form['role']}")
            elif act == "toggle":
                db.execute("UPDATE users SET active=1-active WHERE id=?", (uid,))
                db.audit(g.user["username"], "تفعيل/تعطيل مستخدم", target["username"])
            elif act == "reset" and len(request.form.get("password") or "") >= 8:
                db.execute("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(request.form["password"]), uid))
                db.audit(g.user["username"], "تغيير كلمة مرور", target["username"])
                flash("تم تغيير كلمة المرور.", "ok")
        return redirect(url_for("auth.users"))
    rows = db.query("SELECT id,username,full_name,role,active,created_at,last_login FROM users ORDER BY id")
    log = db.query("SELECT * FROM audit ORDER BY id DESC LIMIT 80")
    return render_template("users.html", active="users", rows=rows, log=log, roles=db.ROLES)
