"""Reports, IOC export (STIX 2.1 / CSV) and the AI Security Analyst.

Analyst: builds an investigation write-up ONLY from the stored evidence.
  * if a local Ollama model is running (free, offline: http://localhost:11434), it writes the
    narrative from the evidence JSON, with an instruction to use nothing else;
  * otherwise a deterministic template writes it. The page says which one was used.
"""

import csv
import io
import json
import os
import re
import uuid
from datetime import datetime, timezone

import requests

from .. import db
from ..analysis import intent as intent_mod

OLLAMA = os.environ.get("HYPER_OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("HYPER_OLLAMA_MODEL", "llama3.2:3b")
NS = uuid.UUID("7b2f1a1e-6a43-4f3d-9a2b-5d1c9e0f4a11")


def _ts(s):
    return (s or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")).replace(" ", "T") + ".000Z"


def _sid(kind, value):
    return f"{kind}--{uuid.uuid5(NS, kind + value)}"


def stix_bundle(scans):
    """STIX 2.1 bundle: one indicator per risky URL/domain, linked to a campaign-less malware-free report."""
    objs = []
    ident = {"type": "identity", "spec_version": "2.1", "id": _sid("identity", "hyper"),
             "created": _ts(None), "modified": _ts(None), "name": "Hyper Phishing Detection",
             "identity_class": "system"}
    objs.append(ident)
    for s in scans:
        if s["verdict"] not in ("Dangerous", "Suspicious"):
            continue
        esc = s["url"].replace("\\", "\\\\").replace("'", "\\'")
        for kind, pattern, value in (("url", f"[url:value = '{esc}']", s["url"]),
                                     ("domain", f"[domain-name:value = '{s['reg_domain']}']", s["reg_domain"])):
            objs.append({
                "type": "indicator", "spec_version": "2.1", "id": _sid("indicator", kind + value),
                "created": _ts(s["created_at"]), "modified": _ts(s["created_at"]),
                "created_by_ref": ident["id"], "name": f"Phishing {kind}: {value}",
                "description": f"Hyper scan #{s['id']}: verdict {s['verdict']}, score {s['score']}.",
                "indicator_types": ["malicious-activity"] if s["verdict"] == "Dangerous" else ["anomalous-activity"],
                "pattern": pattern, "pattern_type": "stix", "valid_from": _ts(s["created_at"]),
                "confidence": int(s["score"] or 0),
                "labels": ["phishing"],
            })
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}


def ioc_csv(scans):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["scan_id", "created_utc", "type", "value", "verdict", "score", "ip"])
    for s in scans:
        if s["verdict"] in ("Dangerous", "Suspicious"):
            w.writerow([s["id"], s["created_at"], "url", s["url"], s["verdict"], s["score"], s["ip"] or ""])
            w.writerow([s["id"], s["created_at"], "domain", s["reg_domain"], s["verdict"], s["score"], s["ip"] or ""])
    return buf.getvalue()


# ---------------------------------------------------------------- analyst
def _facts(scan):
    L = scan["layers"]
    u = L.get("url", {})
    inf = L.get("infra", {})
    return {
        "url": scan["url"], "verdict": scan["verdict"], "score": scan["score"],
        "url_model": {"decision": u.get("decision"), "probability": u.get("prob_phishing"),
                      "top_factors": [f["factor"] for f in u.get("top_factors", [])][:4]},
        "evidence": [e["description"] for e in scan["evidence"]][:20],
        "intent": [l["name"] for l in intent_mod.goals(L.get("intent"))],
        "domain_age_days": (inf.get("whois") or {}).get("age_days"),
        "registrar": (inf.get("whois") or {}).get("registrar"),
        "ip": scan["ip"], "network": (inf.get("ip_owner") or {}).get("network"),
        "tls_issuer": (inf.get("tls") or {}).get("issuer"),
        "virustotal": {k: L.get("vt", {}).get(k) for k in ("status", "malicious", "suspicious", "engines")},
        "decision_steps": [f"{s['layer']}: {s['text']}" for s in scan["summary"]],
        "url_factors": [(f["factor"], f["effect"]) for f in u.get("top_factors", [])][:4],
        "content_shap": [(x["name"], x["shap"], x["value"]) for x in
                         ((L.get("content", {}).get("model") or {}).get("shap") or [])][:5],
        "fusion": L.get("fusion"),
        "visual": {k: (L.get("visual") or {}).get(k) for k in ("status", "brand", "distance", "note")},
        "intent_model": (L.get("intent") or {}).get("model"),
    }


def _reasoning(f):
    """Plain-language reasoning from the models: why, how sure, what would change the decision."""
    out = []
    fu = f.get("fusion") or {}
    if fu:
        ps = fu.get("prediction_set") or []
        if fu.get("alpha") is None:        # page stacker: fixed operating thresholds, NOT a conformal guarantee
            conf = {"phishing": "تجاوز عتبة التصيد (في التقييم: نحو 2% فقط من الصفحات السليمة تتجاوزها)",
                    "legit": "تحت عتبة السلامة (في التقييم: نحو 5% من صفحات التصيد تقع تحتها)"}
            unk = "وقع بين العتبتين، أي أن الأدلة لا تكفي للحسم — لذلك القرار «غير محسوم» بدل التخمين."
        else:
            conf = {"phishing": "النماذج متأكدة بثقة 95% أنه تصيد", "legit": "النماذج متأكدة بثقة 95% أنه سليم"}
            unk = "مجموعة التنبؤ تحتوي على الاحتمالين معًا، أي أن الأدلة لا تكفي للحسم بثقة 95% — لذلك القرار «غير محسوم» بدل التخمين."
        out.append(f"  • احتمال التصيد بعد الدمج {fu.get('prob_phishing', 0):.0%}. " + (conf[ps[0]] if len(ps) == 1 else unk))
        c = fu.get("contributions") or {}
        if c:
            out.append("  • مساهمة كل طبقة في الدمج (log-odds): الرابط {:+.2f}، المحتوى {:+.2f}، التفاعل {:+.2f}{}.".format(
                c.get("url", 0), c.get("content", 0), c.get("interaction", 0),
                (f"، خصائص الصفحة {c['page_features']:+.2f}" if c.get("page_features") else "") +
                (f"، البصري {c['visual']:+.2f}" if c.get("visual") else "")))
    if f.get("url_factors"):
        out.append("  • أقوى أسباب نموذج الرابط: " + "، ".join(f"{a} ({b:+.2f})" for a, b in f["url_factors"]) + ".")
    if f.get("content_shap"):
        out.append("  • أقوى أسباب نموذج المحتوى (SHAP): " + "، ".join(f"{a} ({b:+.2f})" for a, b, _ in f["content_shap"]) + ".")
    v = f.get("visual") or {}
    if v.get("status") == "ok":
        out.append(f"  • التحليل البصري: {v.get('note')}")
    pos = [a for a, b, _ in (f.get("content_shap") or []) if b > 0][:2]
    if f["verdict"] in ("Dangerous", "Suspicious") and pos:
        out.append("  • ما الذي كان سيغيّر القرار؟ لو لم تظهر في الصفحة: " + "، ".join(pos) +
                   " — لانخفض احتمال التصيد. (تفسير مضاد Counterfactual تقريبي من SHAP.)")
    return out


VERDICT_AR = {"Dangerous": "خطير", "Suspicious": "مشبوه", "Safe": "آمن", "Unknown": "أدلة غير كافية"}


def _template(f):
    v = VERDICT_AR.get(f["verdict"], f["verdict"])
    lines = [f"الحكم: {v} (درجة الخطورة {f['score']}/100) للرابط {f['url']}.", ""]
    lines.append("ما تم رصده (الأدلة):")
    lines += [f"  • {e}" for e in f["evidence"]] or ["  • لم تُرصد أي مؤشرات مشبوهة."]
    lines += ["", "كيف وصل النظام للقرار:"]
    lines += [f"  • {s}" for s in f["decision_steps"]]
    rs = _reasoning(f)
    if rs:
        lines += ["", "تفسير النماذج (لماذا، وبأي ثقة):"] + rs
    if f["intent"]:
        im = f.get("intent_model") or {}
        lines += ["", "الهدف المرجّح للهجوم: " + "، ".join(f["intent"]) +
                  (f" (نموذج النية المدرَّب، ثقة {im['confidence']:.0%})." if im.get("confidence") else ".")]
    infra = []
    if f["domain_age_days"] is not None:
        infra.append(f"الدومين مسجّل منذ {f['domain_age_days']} يوم" + (f" لدى {f['registrar']}" if f["registrar"] else ""))
    if f["ip"]:
        infra.append(f"مستضاف على {f['ip']}" + (f" ({f['network']})" if f["network"] else ""))
    if f["tls_issuer"]:
        infra.append(f"شهادة TLS من {f['tls_issuer']}")
    if infra:
        lines += ["", "البنية التحتية: " + "؛ ".join(infra) + "."]
    lines += ["", "الإجراءات المقترحة:"]
    if f["verdict"] in ("Dangerous", "Suspicious"):
        lines += ["  • حظر الرابط والدومين في بوابة البريد والـ Proxy (يمكن تصدير الـ IOCs بصيغة STIX/CSV).",
                  "  • البحث في سجلات البريد والـ Proxy عن مستخدمين آخرين استلموا الرابط أو فتحوه.",
                  "  • إذا أُدخلت بيانات دخول: تغيير كلمة المرور فورًا وإنهاء الجلسات النشطة وتفعيل MFA."]
    elif f["verdict"] == "Unknown":
        lines += ["  • الأدلة غير كافية: أعد الفحص لاحقًا أو افحص يدويًا داخل متصفح معزول."]
    else:
        lines += ["  • لا يلزم إجراء. استمر في المراقبة إذا وصل الرابط من رسالة غير متوقعة."]
    return "\n".join(lines)


def ollama_available():
    try:
        return requests.get(f"{OLLAMA}/api/tags", timeout=2).status_code == 200
    except requests.RequestException:
        return False


def analyst_report(scan):
    f = _facts(scan)
    if ollama_available():
        prompt = ("أنت محلل SOC. اكتب تقرير تحقيق قصيرًا باللغة العربية (حتى 220 كلمة) عن فحص هذا الرابط. "
                  "استخدم فقط الحقائق الموجودة في JSON. لا تخترع حقائق أو أرقامًا أو أسماء. إذا كانت معلومة غير معروفة "
                  "فاذكر أنها غير معروفة. الأقسام: الملخص، الأدلة، الهدف المرجّح، الإجراءات المقترحة.\n\n"
                  + json.dumps(f, ensure_ascii=False))
        try:
            r = requests.post(f"{OLLAMA}/api/generate", timeout=120,
                              json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False,
                                    "options": {"temperature": 0.1}})
            if r.status_code == 200 and r.json().get("response"):
                return {"engine": f"نموذج لغوي محلي ({OLLAMA_MODEL} عبر Ollama) مقيّد بالأدلة المخزنة",
                        "text": r.json()["response"].strip(), "facts": f}
        except requests.RequestException:
            pass
    return {"engine": "قالب تحليلي ثابت (لا يوجد نموذج لغوي محلي يعمل)", "text": _template(f), "facts": f}


def overview():
    q = db.query
    total = q("SELECT COUNT(*) n FROM scans")[0]["n"]
    by_verdict = {r["verdict"]: r["n"] for r in q("SELECT verdict, COUNT(*) n FROM scans GROUP BY verdict")}
    daily = q("SELECT substr(created_at,1,10) d, verdict, COUNT(*) n FROM scans "
              "WHERE created_at >= date('now','-13 day') GROUP BY d, verdict ORDER BY d")
    open_inc = q("SELECT COUNT(*) n FROM incidents WHERE status IN ('New','Investigating','Contained')")[0]["n"]
    by_sev = {r["severity"]: r["n"] for r in q("SELECT severity, COUNT(*) n FROM incidents "
                                                "WHERE status IN ('New','Investigating','Contained') GROUP BY severity")}
    iocs = q("SELECT COUNT(*) n FROM iocs")[0]["n"]
    recent = q("SELECT id,created_at,url,verdict,score,duration_ms FROM scans ORDER BY id DESC LIMIT 8")
    top_domains = q("SELECT reg_domain, COUNT(*) n, MAX(score) s FROM scans WHERE verdict IN ('Dangerous','Suspicious') "
                    "GROUP BY reg_domain ORDER BY n DESC, s DESC LIMIT 6")
    intents = {}
    for r in q("SELECT layers FROM scans WHERE verdict IN ('Dangerous','Suspicious') ORDER BY id DESC LIMIT 300"):
        for l in intent_mod.goals((r["layers"] or {}).get("intent")):
            intents[l["name"]] = intents.get(l["name"], 0) + 1
    avg = q("SELECT AVG(duration_ms) a FROM scans")[0]["a"]
    return {"total": total, "by_verdict": by_verdict, "daily": daily, "open_incidents": open_inc, "by_sev": by_sev,
            "iocs": iocs, "recent": recent, "top_domains": top_domains,
            "intents": sorted(intents.items(), key=lambda x: -x[1])[:6], "avg_ms": int(avg or 0)}


# ---------------------------------------------------------------- analyst Q&A
QA_TOPICS = [
    (r"لماذا|ليه|سبب|why|reason|اشمعنى", "why"),
    (r"دومين|domain|عمر|whois|مسجل|registrar|ip|استضافة|host|شهادة|tls|ssl", "infra"),
    (r"افعل|إجراء|اجراء|اعمل|action|recommend|what should|توصي|نعمل", "actions"),
    (r"هدف|intent|يسرق|نوع الهجوم|goal", "intent"),
    (r"virustotal|vt|محركات|antivirus", "vt"),
    (r"موديل|نموذج|model|احتمال|probability|ثقة", "model"),
    (r"دليل|أدلة|ادلة|evidence|مؤشرات|indicators", "evidence"),
]


def answer(scan, question):
    """Answer an analyst's question about one scan, using only stored facts.
    With a local LLM (Ollama) the facts + question go to the model; otherwise a deterministic topic matcher answers."""
    f = _facts(scan)
    q = (question or "").strip()[:500]
    if not q:
        return {"engine": "-", "text": "اكتب سؤالًا."}
    if ollama_available():
        prompt = ("أنت مساعد محلل أمني. أجب عن سؤال المحلل باللغة العربية باختصار، معتمدًا فقط على الحقائق في JSON. "
                  "إذا لم تكن الإجابة موجودة في الحقائق فقل: لا تتوفر هذه المعلومة في الأدلة المسجلة.\n\n"
                  f"الحقائق: {json.dumps(f, ensure_ascii=False)}\n\nالسؤال: {q}")
        try:
            r = requests.post(f"{OLLAMA}/api/generate", timeout=120, json={"model": OLLAMA_MODEL, "prompt": prompt,
                              "stream": False, "options": {"temperature": 0.1}})
            if r.status_code == 200 and r.json().get("response"):
                return {"engine": f"Ollama ({OLLAMA_MODEL})", "text": r.json()["response"].strip()}
        except requests.RequestException:
            pass
    topics = [t for pat, t in QA_TOPICS if re.search(pat, q.lower())] or ["why"]
    out = []
    for t in topics[:2]:
        if t == "why":
            out.append(f"الحكم «{VERDICT_AR.get(f['verdict'])}» بدرجة {f['score']}/100 بسبب: "
                       + ("؛ ".join(f["evidence"][:5]) or "عدم وجود مؤشرات خطر") + ".")
        elif t == "infra":
            out.append(f"عمر الدومين: {f['domain_age_days'] if f['domain_age_days'] is not None else 'غير معروف'} يوم؛ "
                       f"المسجِّل: {f['registrar'] or 'غير معروف'}؛ IP: {f['ip'] or 'غير معروف'} "
                       f"({f['network'] or 'شبكة غير معروفة'})؛ مُصدر الشهادة: {f['tls_issuer'] or 'غير معروف'}.")
        elif t == "actions":
            out.append(_template(f).split("الإجراءات المقترحة:")[-1].strip())
        elif t == "intent":
            out.append("الهدف المرجّح: " + ("، ".join(f["intent"]) if f["intent"] else "لم يُحدَّد هدف واضح من الأدلة") + ".")
        elif t == "vt":
            v = f["virustotal"]
            out.append(f"VirusTotal: {v.get('malicious')} ضار من {v.get('engines')} محرك." if v.get("status") == "ok"
                       else "نتيجة VirusTotal غير متاحة لهذا الفحص.")
        elif t == "model":
            u = f["url_model"]
            out.append(f"نموذج الرابط قرر «{u['decision']}» باحتمال تصيد {u['probability'] if u['probability'] is not None else '-'}؛ "
                       "أهم العوامل: " + ("، ".join(u["top_factors"]) or "-") + ".")
        elif t == "evidence":
            out.append("الأدلة المسجلة:\n" + "\n".join(f"• {e}" for e in f["evidence"]) if f["evidence"] else "لا توجد أدلة مسجلة.")
    return {"engine": "مطابقة موضوعات على الأدلة المخزنة (بدون نموذج لغوي)", "text": "\n\n".join(out)}


def live():
    q = db.query
    return {
        "scans": q("SELECT COUNT(*) n FROM scans")[0]["n"],
        "dangerous": q("SELECT COUNT(*) n FROM scans WHERE verdict='Dangerous'")[0]["n"],
        "open_incidents": q("SELECT COUNT(*) n FROM incidents WHERE status IN ('New','Investigating','Contained')")[0]["n"],
        "iocs": q("SELECT COUNT(*) n FROM iocs")[0]["n"],
        "alerts_24h": alerts_count(),
        "events": [dict(r) for r in q(
            "SELECT 'scan' kind, id, created_at, url label, verdict, score FROM scans "
            "UNION ALL SELECT 'email', id, created_at, subject, verdict, score FROM emails "
            "UNION ALL SELECT 'file', id, created_at, filename, verdict, score FROM files "
            "ORDER BY created_at DESC LIMIT 8")],
    }


def alerts_count():
    return db.query("SELECT (SELECT COUNT(*) FROM scans WHERE verdict IN ('Dangerous','Suspicious') AND created_at>=datetime('now','-1 day'))"
                    " + (SELECT COUNT(*) FROM emails WHERE verdict IN ('Dangerous','Suspicious') AND created_at>=datetime('now','-1 day'))"
                    " + (SELECT COUNT(*) FROM files WHERE verdict IN ('Dangerous','Suspicious') AND created_at>=datetime('now','-1 day')) n")[0]["n"]
