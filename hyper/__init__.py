"""Hyper Phishing Detection platform (Flask).

Layout:
  config.py            paths and settings (.env)
  db.py                SQLite storage (scans, incidents, IOCs, feeds, e-mails, files, users, audit)
  analysis/            one module per analysis layer
  services/            scanner, intake (e-mail/file), feeds, graph/campaigns, reports, analyst
  web/                 HTML pages, login/users, REST API
"""

import os
import threading
import time
from datetime import timedelta

from flask import Flask, request


def _feed_scheduler(hours):
    from .services import feeds

    def loop():
        time.sleep(30)
        while True:
            for src in list(feeds.FEEDS):
                try:
                    feeds.refresh(src)
                except Exception:
                    pass
            time.sleep(hours * 3600)
    threading.Thread(target=loop, name="feed-scheduler", daemon=True).start()


def create_app(testing=False):
    from . import config, db
    from .web import auth
    from .web.api import bp as api_bp
    from .web.pages import bp as pages_bp

    from .services import persist
    if not testing and persist.enabled():
        try:
            print("persist:", persist.restore())
        except Exception as e:
            print("persist: restore failed:", type(e).__name__, e)

    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.update(TESTING=testing, MAX_CONTENT_LENGTH=25 * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
                      SESSION_COOKIE_SECURE=config.PUBLIC)
    if config.PUBLIC:                      # behind the hosting proxy (HTTPS terminated there)
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    db.init()
    app.secret_key = config.secret("FLASK_SECRET")
    auth.init_app(app)
    app.register_blueprint(auth.bp)
    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp, url_prefix="/api/v1")

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.endpoint not in ("pages.landing", "pages.robots", "pages.sitemap", "pages.healthz", "static", "pages.cron_feeds", "pages.collect"):
            resp.headers["X-Robots-Tag"] = "noindex, nofollow"      # private pages never go to search engines
        if config.PUBLIC:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        origin = request.headers.get("Origin", "")
        if request.path.startswith("/api/") and origin.startswith(("chrome-extension://", "moz-extension://")):
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Headers"] = "X-API-Key, Content-Type"
            resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, OPTIONS"
        return resp

    @app.template_filter("pct")
    def _pct(v):
        return "—" if v is None else f"{float(v) * 100:.1f}%"

    @app.template_filter("size")
    def _size(n):
        n = n or 0
        return f"{n / 1048576:.1f} MB" if n >= 1048576 else f"{n / 1024:.1f} KB" if n >= 1024 else f"{n} B"

    @app.context_processor
    def _globals():
        return {"APP_VERSION": config.APP_VERSION}

    if not testing and not config.SERVERLESS:
        persist.start()
    hours = float(os.environ.get("HYPER_FEED_HOURS", "6"))
    if not testing and not config.SERVERLESS and hours > 0 and os.environ.get("WERKZEUG_RUN_MAIN") != "false":
        _feed_scheduler(hours)
    return app
