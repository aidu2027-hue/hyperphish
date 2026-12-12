"""Dynamic layer: what the page DOES when its JavaScript runs, observed in the isolated browser (hyper/sandbox).
Only used when HYPER_DYNAMIC=1 AND the sandbox prerequisites exist; otherwise the layer says why it was skipped (no fake results)."""
from urllib.parse import urlparse

from .. import config


def run(url, static_pw, reg_of):
    """-> dict {status, reason?, evidence:[(kind, severity, text, points)], summary:{...}, rendered_feats?}"""
    if not config.DYNAMIC_ANALYSIS:
        return {"status": "skipped", "reason": "التحليل الديناميكي غير مفعّل على هذه النسخة (يحتاج بيئة معزولة لا توفرها الاستضافة الحالية)."}
    from ..sandbox import runner
    r = runner.analyze(url, timeout=config.DYNAMIC_TIMEOUT)
    if r.get("status") != "ok":
        return {"status": r.get("status", "error"), "reason": r.get("reason") or "", "evidence": []}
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
    return {"status": "ok", "evidence": ev,
            "summary": {"final_url": r.get("final_url"), "seconds": r.get("seconds"), "requests": len(r.get("requests", [])),
                        "external_hosts": len(hosts), "dialogs": len(r.get("dialogs", [])), "popups": r.get("popups", 0),
                        "downloads": r.get("downloads", 0), "blocked_connections": r.get("egress_blocked", 0), "dom": ds},
            "dom_html": r.get("dom_html", "")}
