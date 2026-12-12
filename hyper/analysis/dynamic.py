"""Dynamic layer: what the page DOES when its JavaScript runs, observed in the isolated browser (hyper/sandbox).
Only used when HYPER_DYNAMIC=1 AND the sandbox prerequisites exist; otherwise the layer says why it was skipped (no fake results)."""
from urllib.parse import urlparse

from .. import config


def _vbox_ready():
    try:
        from ..sandbox import vbox
        return vbox.available()
    except Exception:
        return False


def _friendly(reason):
    """Plain-Arabic cause for the commonest failures of the Sandbox backend (the raw text stays in brackets)."""
    if "http 403" in reason or "http 401" in reason:
        return "رفضت Vercel صلاحية الـ Token (" + reason + "): الـ Token يجب أن يكون من الحساب الذي يملك فريق الـ Sandbox."
    if "ModuleNotFoundError" in reason:
        return "مكتبة Vercel Sandbox غير مثبتة في بيئة الموقع (" + reason + ")."
    if "timed out" in reason:
        return "انتهت مهلة الـ Sandbox قبل اكتمال الفحص."
    return reason


def run(url, static_pw, reg_of):
    """-> dict {status, reason?, evidence:[(kind, severity, text, points)], summary:{...}, rendered_feats?}"""
    if config.SANDBOX_URL and config.SANDBOX_TOKEN:            # separate worker host: untrusted pages never run on the app server
        import requests
        try:
            resp = requests.post(config.SANDBOX_URL + "/analyze", json={"url": url}, headers={"Authorization": "Bearer " + config.SANDBOX_TOKEN},
                                 timeout=config.DYNAMIC_TIMEOUT + 20)
            r = resp.json() if resp.status_code == 200 else {"status": "error", "reason": f"sandbox service http {resp.status_code}"}
        except Exception as e:
            r = {"status": "error", "reason": "sandbox service unreachable (" + type(e).__name__ + ")"}
        where = "remote"
    elif _vbox_ready():                                       # Vercel Sandbox microVM per analysis (site's own OIDC, or token fallback)
        from ..sandbox import vbox
        r = vbox.analyze(url); where = "vercel-sandbox"
    elif config.DYNAMIC_ANALYSIS:
        from ..sandbox import runner
        r = runner.analyze(url, timeout=config.DYNAMIC_TIMEOUT); where = "local"
    else:
        return {"status": "skipped", "reason": "لم يُربط خادم Sandbox منفصل بهذه النسخة بعد (الاستضافة الحالية لا تشغّل متصفحًا معزولًا)."}
    if r.get("status") != "ok":
        return {"status": r.get("status", "error"), "reason": _friendly(r.get("reason") or ""), "evidence": []}
    ev = []
    ds = r.get("dom_stats") or {}
    req_host = reg_of((urlparse(url).hostname or "").lower())
    fin_host = reg_of((urlparse(r.get("final_url") or url).hostname or "").lower())
    if ds.get("pw", 0) > static_pw:
        ev.append(("dynamic_password_field", "medium", "ظهر حقل كلمة مرور بعد تشغيل JavaScript ولم يكن في HTML الأصلي (إخفاء النموذج عن الفحص الثابت).", 15))
    if fin_host and fin_host != req_host:
        ev.append(("runtime_redirect", "medium", f"انتقلت الصفحة أثناء التشغيل إلى موقع آخر ({fin_host}).", 10))
    if r.get("popups"):
        ev.append(("popups", "medium", f"حاولت الصفحة فتح {r['popups']} نافذة منبثقة.", 10))
    if any(d["type"] in ("prompt", "confirm", "beforeunload") for d in r.get("dialogs", [])) or len(r.get("dialogs", [])) >= 2:
        ev.append(("dialogs", "medium", "الصفحة تعرض نوافذ تنبيه/إدخال متكررة (أسلوب شائع في صفحات الدعم الوهمية).", 10))
    if r.get("downloads"):
        ev.append(("auto_download", "high", "الصفحة حاولت تنزيل ملف تلقائيًا (لم يُحفظ).", 20))
    if ds.get("fullscreen_overlay"):
        ev.append(("fullscreen_overlay", "medium", "طبقة تغطي الشاشة كاملة فوق الصفحة (تقنية خداع شائعة).", 10))
    if ds.get("hidden_iframes"):
        ev.append(("dynamic_hidden_iframe", "medium", f"{ds['hidden_iframes']} إطار مخفي بعد التشغيل.", 10))
    internal = [e for e in r.get("egress", []) if not e["allowed"] and e["reason"].startswith("non-public")]
    if internal:
        ev.append(("internal_probe", "high", f"الصفحة حاولت الاتصال بعناوين داخلية/خاصة ({internal[0]['host']}) — تم منعها بالعزل.", 25))
    hosts = {e["host"] for e in r.get("egress", []) if e["allowed"]}
    return {"status": "ok", "where": where, "evidence": ev,
            "summary": {"final_url": r.get("final_url"), "seconds": r.get("seconds"), "requests": len(r.get("requests", [])),
                        "external_hosts": len(hosts), "dialogs": len(r.get("dialogs", [])), "popups": r.get("popups", 0),
                        "downloads": r.get("downloads", 0), "blocked_connections": r.get("egress_blocked", 0), "dom": ds,
                        "redirects": [{"to": x.get("to"), "status": x.get("status")} for x in r.get("redirects", [])[:10]],
                        "external_hosts_list": sorted(hosts)[:15], "title": r.get("title")},
            "dom_html": r.get("dom_html", "")}
