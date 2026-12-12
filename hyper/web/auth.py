"""Users, roles and login (session based). The REST API keeps its own X-API-Key."""

import functools
import hashlib
import os
import re
import secrets
import smtplib
import time
from email.message import EmailMessage

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .. import config, db

bp = Blueprint("auth", __name__)
ROLE_AR = {"admin": "مدير النظام", "analyst": "محلل أمني", "viewer": "مشاهد", "user": "مستخدم", "demo": "حساب تجريبي"}
RANK = {"viewer": 0, "demo": 1, "user": 1, "analyst": 1, "admin": 2}
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[A-Za-z]{2,}$")
RESET_TTL_MIN = 30
OPEN_ENDPOINTS = {"auth.login", "auth.setup", "auth.guest", "auth.signup", "auth.forgot", "auth.reset", "static", "pages.landing", "pages.robots", "pages.sitemap", "pages.healthz", "pages.cron_feeds", "pages.collect"}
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
    # only temporary demo accounts: role 'demo' AND the exact generated name guest-xxxxxx; a real account is never matched
    old = [u for u in db.query("SELECT id,username FROM users WHERE role='demo' AND username LIKE 'guest-%' "
                               "AND created_at < datetime('now', ?)", (f"-{GUEST_TTL_H} hours",))
           if re.fullmatch(r"guest-[0-9a-f]{6}", u["username"])]
    for u in old:
        db.execute("DELETE FROM users WHERE id=? AND role='demo'", (u["id"],))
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
        if g.user["role"] in db.ISOLATED_ROLES:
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
        ident = (request.form.get("username") or "").strip()
        u = db.one("SELECT * FROM users WHERE lower(username)=lower(?) OR lower(email)=lower(?) ORDER BY active DESC LIMIT 1",
                   (ident, ident))
        reason = "no_such_account" if not u else "disabled_account" if not u["active"] else None
        if u and not reason and not check_password_hash(u["pw_hash"], request.form.get("password") or ""):
            reason = "wrong_password"
        if u and not reason:
            session.clear()
            session["uid"] = u["id"]
            session.permanent = True
            db.execute("UPDATE users SET last_login=? WHERE id=?", (db.now(), u["id"]))
            db.audit(u["username"], "تسجيل دخول")
            nxt = request.args.get("next") or ""
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") and nxt != "/?" else url_for("pages.overview"))
        _FAILS[ip] = fails + [time.time()]
        db.audit(ident[:60], "محاولة دخول فاشلة", f"{reason} · {ip}")
        flash("البريد الإلكتروني (أو اسم المستخدم) أو كلمة المرور غير صحيحة.", "error")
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
                db.backup_user(db.one("SELECT id FROM users WHERE username=?", (u,))["id"])
                flash(f"تمت إضافة المستخدم {u}.", "ok")
        elif act == "reset_link":
            uid = request.form.get("uid", type=int)
            target = db.one("SELECT id,username FROM users WHERE id=?", (uid,)) or abort(404)
            token = secrets.token_urlsafe(32)
            db.execute("INSERT INTO password_resets(user_id,token_hash,created_at) VALUES(?,?,?)",
                       (uid, hashlib.sha256(token.encode()).hexdigest(), db.now()))
            db.audit(g.user["username"], "إنشاء رابط استعادة", target["username"])
            flash(f"رابط استعادة كلمة المرور للمستخدم {target['username']} (صالح {RESET_TTL_MIN} دقيقة، أرسله له): "
                  + url_for("auth.reset", token=token, _external=True), "ok")
        elif act in ("role", "toggle", "reset"):
            uid = request.form.get("uid", type=int)
            target = db.one("SELECT * FROM users WHERE id=?", (uid,)) or abort(404)
            if target["id"] == g.user["id"] and act != "reset":
                flash("لا يمكنك تعديل صلاحياتك أو تعطيل حسابك بنفسك.", "error")
            elif act == "role" and request.form.get("role") in db.ROLES:
                db.execute("UPDATE users SET role=? WHERE id=?", (request.form["role"], uid))
                db.audit(g.user["username"], "تغيير صلاحية", f"{target['username']} → {request.form['role']}")
                db.backup_user(uid)
            elif act == "toggle":
                db.execute("UPDATE users SET active=1-active WHERE id=?", (uid,))
                db.audit(g.user["username"], "تفعيل/تعطيل مستخدم", target["username"])
                db.backup_user(uid)
            elif act == "reset" and len(request.form.get("password") or "") >= 8:
                db.execute("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(request.form["password"]), uid))
                db.audit(g.user["username"], "تغيير كلمة مرور", target["username"])
                db.backup_user(uid)
                flash("تم تغيير كلمة المرور.", "ok")
        return redirect(url_for("auth.users"))
    rows = db.query("SELECT id,username,email,full_name,role,active,created_at,last_login FROM users "
                    "WHERE username NOT LIKE 'guest-%' ORDER BY id")
    log = db.query("SELECT * FROM audit ORDER BY id DESC LIMIT 80")
    pending = db.query("SELECT r.created_at, u.id uid, u.email FROM password_resets r JOIN users u ON u.id=r.user_id "
                       "WHERE r.used=0 AND r.created_at >= datetime('now','-1 day') ORDER BY r.id DESC LIMIT 20")
    return render_template("users.html", active="users", rows=rows, log=log, roles=db.ROLES, pending=pending)


@bp.route("/users/diagnose")
@require("admin")
def users_diagnose():
    """Read-only evidence about accounts: counts, id gaps (= deleted rows), sign-ups in the audit log that have no
    account, accounts only present in the insert-only backup table, failed-login reasons. Changes nothing."""
    rows = db.query("SELECT id,username,email,role,active,created_at,last_login,substr(pw_hash,1,7) h FROM users ORDER BY id")
    ids = [r["id"] for r in rows]
    seq = (db.one("SELECT seq FROM sqlite_sequence WHERE name='users'") or {}).get("seq")
    gaps = [i for i in range(1, (max(ids) if ids else 0) + 1) if i not in set(ids)]
    present = {(r["email"] or r["username"] or "").lower() for r in rows}
    signups = db.query("SELECT user,MIN(created_at) first_at,COUNT(*) n FROM audit WHERE action='إنشاء حساب جديد' GROUP BY user")
    missing = [s for s in signups if (s["user"] or "").lower() not in present]
    try:
        bk = db.query("SELECT user_id,username,email,role,active,created_at FROM users_backup")
        only_bk = [b for b in bk if b["user_id"] not in set(ids)]
    except Exception:
        bk, only_bk = None, None
    fails = db.query("SELECT target, COUNT(*) n FROM audit WHERE action='محاولة دخول فاشلة' AND created_at >= datetime('now','-14 day') "
                     "GROUP BY target ORDER BY n DESC LIMIT 40")
    by = {}
    for r in rows:
        k = f"{r['role']}/{'active' if r['active'] else 'disabled'}"
        by[k] = by.get(k, 0) + 1
    return {"accounts": len(rows), "by_role_state": by, "max_id": max(ids) if ids else 0, "autoincrement_seq": seq,
            "id_gaps_deleted_rows": gaps, "hash_formats": sorted({r["h"] for r in rows}),
            "signups_in_audit": len(signups), "signups_without_account": missing,
            "backup_rows": None if bk is None else len(bk), "in_backup_but_not_in_users": only_bk,
            "failed_logins_14d": fails, "emails_missing_@": [r["username"] for r in rows if "@" not in (r["email"] or r["username"] or "")][:20]}


# ------------------------------------------------------------------ self sign-up, password reset
_SIGNUP_IPS, _FORGOT_IPS = {}, {}


def _client_ip():
    return request.remote_addr or "?"


def _limited(store, limit, window=3600):
    ip = _client_ip()
    hits = [t for t in store.get(ip, []) if time.time() - t < window]
    if len(hits) >= limit:
        return True
    store[ip] = hits + [time.time()]
    return False


def password_problem(pw, confirm):
    if len(pw) < 8:
        return "كلمة المرور يجب أن تكون 8 أحرف على الأقل."
    if not re.search(r"[A-Za-z\u0600-\u06FF]", pw) or not re.search(r"\d", pw):
        return "كلمة المرور يجب أن تحتوي على حروف وأرقام."
    if pw != confirm:
        return "كلمتا المرور غير متطابقتين."
    return None


@bp.route("/signup", methods=["GET", "POST"])
def signup():
    if g.get("user"):
        return redirect(url_for("pages.overview"))
    form = {}
    if request.method == "POST":
        form = {k: (request.form.get(k) or "").strip() for k in ("full_name", "email")}
        email = form["email"].lower()
        pw, confirm = request.form.get("password") or "", request.form.get("confirm") or ""
        err = None
        if len(form["full_name"]) < 3:
            err = "اكتب الاسم الكامل (3 أحرف على الأقل)."
        elif not EMAIL_RE.match(email):
            err = "البريد الإلكتروني غير صحيح."
        else:
            err = password_problem(pw, confirm)
        if not err and db.one("SELECT 1 x FROM users WHERE email=? OR username=?", (email, email)):
            err = "هذا البريد الإلكتروني مسجّل بالفعل. سجّل الدخول أو استخدم «نسيت كلمة المرور»."
        if not err and _limited(_SIGNUP_IPS, 5):
            err = "تم إنشاء عدد كبير من الحسابات من جهازك. حاول بعد ساعة."
        if err:
            flash(err, "error")
            return render_template("auth.html", mode="signup", form=form), 400
        uid = db.execute("INSERT INTO users(username,email,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?,?)",
                         (email, email, form["full_name"], generate_password_hash(pw), "user", db.now()))
        db.audit(email, "إنشاء حساب جديد", _client_ip())
        db.backup_user(uid)
        session.clear()
        session["uid"] = uid
        session.permanent = True
        flash("تم إنشاء حسابك بنجاح. مرحبًا بك في HyperPhish — بياناتك وفحوصاتك خاصة بك.", "ok")
        return redirect(url_for("pages.overview"))
    return render_template("auth.html", mode="signup", form=form)


def _send_reset_mail(to, link):
    """Sends the reset link when an SMTP server is configured (SMTP_HOST, SMTP_USER, SMTP_PASSWORD, SMTP_FROM)."""
    host = os.environ.get("SMTP_HOST")
    if not host:
        return False
    msg = EmailMessage()
    msg["Subject"] = "HyperPhish — استعادة كلمة المرور"
    msg["From"] = os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER")
    msg["To"] = to
    msg.set_content(f"لإعادة تعيين كلمة المرور افتح الرابط التالي خلال {RESET_TTL_MIN} دقيقة:\n{link}\n\n"
                    "إذا لم تطلب ذلك فتجاهل هذه الرسالة.")
    try:
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587")), timeout=20) as s:
            s.starttls()
            s.login(os.environ.get("SMTP_USER", ""), os.environ.get("SMTP_PASSWORD", ""))
            s.send_message(msg)
        return True
    except (OSError, smtplib.SMTPException):
        return False


@bp.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        if not EMAIL_RE.match(email):
            flash("البريد الإلكتروني غير صحيح.", "error")
            return render_template("auth.html", mode="forgot"), 400
        if _limited(_FORGOT_IPS, 5):
            flash("طلبات كثيرة. حاول بعد ساعة.", "error")
            return render_template("auth.html", mode="forgot"), 429
        u = db.one("SELECT id,email FROM users WHERE email=? AND active=1", (email,))
        if u:
            token = secrets.token_urlsafe(32)
            db.execute("INSERT INTO password_resets(user_id,token_hash,created_at) VALUES(?,?,?)",
                       (u["id"], hashlib.sha256(token.encode()).hexdigest(), db.now()))
            link = url_for("auth.reset", token=token, _external=True)
            sent = _send_reset_mail(email, link)
            db.audit(email, "طلب استعادة كلمة المرور", "أُرسل بالبريد" if sent else "بانتظار المدير")
        # same answer whether the e-mail exists or not (no account enumeration)
        flash("إذا كان البريد مسجّلًا لدينا فسيصلك رابط إعادة التعيين. إذا لم يصلك خلال دقائق، "
              "تواصل مع مدير المنصة ليرسل لك الرابط.", "ok")
        return redirect(url_for("auth.login"))
    return render_template("auth.html", mode="forgot")


def _valid_reset(token):
    row = db.one("SELECT * FROM password_resets WHERE token_hash=? AND used=0",
                 (hashlib.sha256((token or "").encode()).hexdigest(),))
    if not row:
        return None
    age = db.one("SELECT (julianday('now') - julianday(?)) * 1440 m", (row["created_at"],))["m"]
    return row if age is not None and age <= RESET_TTL_MIN else None


@bp.route("/reset/<token>", methods=["GET", "POST"])
def reset(token):
    row = _valid_reset(token)
    if not row:
        flash("رابط إعادة التعيين غير صالح أو منتهي الصلاحية. اطلب رابطًا جديدًا.", "error")
        return redirect(url_for("auth.forgot"))
    if request.method == "POST":
        pw, confirm = request.form.get("password") or "", request.form.get("confirm") or ""
        err = password_problem(pw, confirm)
        if err:
            flash(err, "error")
            return render_template("auth.html", mode="reset", token=token), 400
        db.execute("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(pw), row["user_id"]))
        db.execute("UPDATE password_resets SET used=1 WHERE user_id=?", (row["user_id"],))
        db.audit(str(row["user_id"]), "تغيير كلمة المرور عبر رابط الاستعادة")
        db.backup_user(row["user_id"])
        flash("تم تغيير كلمة المرور. سجّل الدخول الآن.", "ok")
        return redirect(url_for("auth.login"))
    return render_template("auth.html", mode="reset", token=token)
