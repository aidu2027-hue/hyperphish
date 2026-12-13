"""View-model for the URL-analysis result page (/url/<id>). Uses ONLY URL-level evidence: the URL model, URL rules, look-alike
detection, threat-intel hits, domain registration / certificate facts and VirusTotal. It never uses page content, so the URL result
and the page-content result stay separate."""
import re
from urllib.parse import urlparse

URL_RULES = {   # evidence type -> (severity, Arabic explanation, what it means for the risk)
    "is_ip": ("high", "المضيف عنوان IP وليس اسم دومين.", "المواقع الشرعية نادرًا ما تستخدم IP مباشرة"),
    "has_at": ("high", "الرابط يحتوي على '@' قبل المضيف، وهذا قد يخفي الوجهة الحقيقية.", "يخدع القارئ ليظن أن الوجهة موقع آخر"),
    "has_punycode": ("high", "المضيف يستخدم punycode (xn--) الذي قد يقلّد حروفًا أخرى.", "يُستخدم لانتحال دومينات مألوفة بحروف مشابهة"),
    "brand_not_owner": ("high", "يظهر اسم علامة تجارية معروفة، لكن الموقع ليس ملكًا لها.", "انتحال علامة تجارية شائع في التصيد"),
    "credential_words_in_host": ("medium", "اسم المضيف يحتوي على كلمات دخول (login, verify, account...).", "تُستخدم لإيهام الضحية بأنها صفحة حساب"),
    "is_hosting_platform": ("low", "الموقع صفحة فرعية على منصة استضافة مشتركة.", "المنصة نفسها موثوقة لكن أي شخص يستطيع نشر صفحة عليها"),
    "has_port": ("low", "الرابط يستخدم منفذًا (port) صريحًا.", "غير معتاد في المواقع العامة"),
}
SEV_W = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
LEVELS = {
    "Dangerous": ("خطير", "لا تفتح الرابط ولا تُدخل أي بيانات. إن وصلك في رسالة فلا تردّ عليها، وأبلغ الجهة المعنية أو فريق الأمن، واحذف الرسالة. إن كنت فتحته وأدخلت بيانات فغيّر كلمة المرور فورًا وفعّل التحقق بخطوتين."),
    "Suspicious": ("مشبوه", "تجنّب فتح الرابط من الرسالة أو الرابط نفسه. إن كنت تحتاجه فادخل الموقع بكتابة عنوانه الرسمي بنفسك، ولا تُدخل بيانات حساس فيه، وراجع مع الجهة المرسلة بقناة أخرى."),
    "Safe": ("آمن", "لا توجد مؤشرات تصيد على مستوى الرابط. هذا لا يضمن سلامة الصفحة نفسها؛ ابقَ حذرًا قبل إدخال كلمات المرور وراجع تحليل المحتوى للتأكد."),
    "Unknown": ("أدلة غير كافية", "لا نملك أدلة كافية للحكم. لا تُدخل بيانات حساسة، وتحقق من المصدر، وجرّب تحليل المحتوى أو فحصًا كاملًا للحصول على أدلة إضافية."),
}


def anatomy(url, reg_domain):
    p = urlparse(url)
    host = (p.hostname or "")
    sub = host[:-len(reg_domain)].rstrip(".") if reg_domain and host.endswith(reg_domain) else ""
    return [("البروتوكول", p.scheme.upper() + (" (غير مشفّر)" if p.scheme == "http" else "")), ("اسم المضيف", host),
            ("الدومين المسجَّل", reg_domain or "—"), ("نطاقات فرعية", f"{len(sub.split('.')) if sub else 0}" + (f" ({sub})" if sub else "")),
            ("طول الرابط", f"{len(url)} حرف"), ("عمق المسار", str(len([x for x in p.path.split('/') if x]))),
            ("معاملات الاستعلام", str(len([x for x in p.query.split('&') if x]))), ("منفذ صريح", str(p.port) if p.port else "لا"),
            ("حروف غير لاتينية", "نعم" if re.search(r"[^\x00-\x7f]", host) else "لا")]


def build(s):
    L = s.get("layers") or {}
    u, lk, intel, inf, vt = (L.get(k) or {} for k in ("url", "lookalike", "intel", "infra", "vt"))
    ev = []
    for e in u.get("evidence", []) or []:
        sev, text, meaning = URL_RULES.get(e["type"], ("low", e.get("description", ""), ""))
        ev.append({"group": "الرابط", "severity": sev, "title": text, "meaning": meaning})
    for e in lk.get("evidence", []) or []:
        ev.append({"group": "تقليد الدومين", "severity": e.get("severity", "medium"), "title": e.get("description", ""),
                   "meaning": "الدومين مصمَّم ليشبه علامة معروفة"})
    for h in intel.get("hits", []) or []:
        ev.append({"group": "الاستخبارات", "severity": "critical", "title": f"الـ {h['type']} مُدرج في مصدر التهديدات {h['source']} (آخر ظهور {h.get('last_seen', '—')}).",
                   "meaning": "جهة خارجية سبق أن رصدته في هجمات"})
    for e in inf.get("evidence", []) or []:
        if e.get("severity") != "info":
            ev.append({"group": "الدومين", "severity": e.get("severity", "low"), "title": e.get("description", ""), "meaning": "من بيانات تسجيل الدومين والشهادة"})
    if vt.get("status") == "ok" and vt.get("malicious"):
        ev.append({"group": "VirusTotal", "severity": "high", "title": f"{vt['malicious']} محرك من {vt.get('engines')} يصنّف الرابط كضار.", "meaning": "إجماع محركات فحص خارجية"})
    ev.sort(key=lambda e: -SEV_W.get(e["severity"], 0))
    # URL-only verdict (page content is deliberately NOT used)
    dec, p = u.get("decision"), u.get("prob_phishing")
    worst = max([SEV_W.get(e["severity"], 0) for e in ev] or [0])
    if intel.get("hits") or (vt.get("status") == "ok" and (vt.get("malicious") or 0) >= 3):
        level = "Dangerous"
    elif u.get("status") == "ok" and dec == "phishing":
        level = "Dangerous" if (p or 0) >= 0.9 or worst >= 3 else "Suspicious"
    elif worst >= 3:
        level = "Suspicious"
    elif u.get("status") == "ok" and dec == "legit":
        level = "Safe"
    else:
        level = "Unknown"
    top = [e["title"] for e in ev[:3]]
    why = {"Dangerous": "رُصدت مؤشرات قوية على أن الرابط تصيّد", "Suspicious": "رُصدت مؤشرات مقلقة لكنها لا تكفي للجزم",
           "Safe": "لم تُرصد مؤشرات تصيد على مستوى الرابط", "Unknown": "الأدلة المتاحة لا تكفي لحكم موثوق"}[level]
    summary = why + (": " + "؛ ".join(top) if top and level != "Safe" else ".")
    if u.get("status") == "ok" and p is not None:
        summary += f" تقدير النموذج لاحتمال التصيد {p:.0%}."
    who = inf.get("whois") or {}
    tls = inf.get("tls") or {}
    domain = [("الدومين", s.get("reg_domain") or s.get("host")), ("عنوان IP", s.get("ip") or "—"),
              ("عمر الدومين", f"{who['age_days']} يوم" if who.get("age_days") is not None else "غير متاح (لم يُجرَ فحص البنية)"),
              ("المسجِّل", who.get("registrar") or "—"), ("شهادة TLS", tls.get("issuer") or ("غير متاح" if tls.get("status") != "ok" else "—")),
              ("مصادر التهديد", "مُدرج" if intel.get("hits") else "غير مُدرج")]
    chain = (((L.get("content") or {}).get("facts") or {}).get("redirect_chain")) or []
    return {"level": level, "score": gauge_score(level, p if u.get("status") == "ok" else None), "label": LEVELS[level][0], "recommendation": LEVELS[level][1], "prob": p, "summary": summary,
            "score_note": score_note(level, gauge_score(level, p if u.get("status") == "ok" else None), p if u.get("status") == "ok" else None),
            "evidence": ev, "anatomy": anatomy(s["url"], s.get("reg_domain")), "domain": domain, "redirects": chain,
            "factors": [f for f in (u.get("top_factors") or [])][:8], "model": u.get("model_version"), "model_ok": u.get("status") == "ok",
            "step": {"Safe": 1, "Unknown": 2, "Suspicious": 3, "Dangerous": 4}[level]}


RANGES = {"Safe": (0, 29), "Unknown": (30, 49), "Suspicious": (50, 74), "Dangerous": (75, 100)}


def gauge_score(level, prob=None, fallback=None):
    """0-100 risk number for the gauge, always inside the band of the final verdict so the dial and the label never disagree."""
    lo, hi = RANGES[level]
    base = round(prob * 100) if prob is not None else (fallback if fallback is not None else (lo + hi) // 2)
    return max(lo, min(hi, base))


def score_note(level, score, prob):
    """One sentence that says how the dial number relates to the raw model probability, so the two numbers never look contradictory."""
    lo, hi = RANGES[level]
    if prob is None:
        return f"لا يوجد احتمال من النموذج لهذا التحليل، فالدرجة ({score}) تمثّل منتصف نطاق الحكم «{LEVELS[level][0]}» ({lo}–{hi})."
    raw = round(prob * 100)
    if raw == score:
        return f"الدرجة ({score}) تساوي احتمال النموذج ({raw}%) لأنه يقع داخل نطاق الحكم «{LEVELS[level][0]}» ({lo}–{hi})."
    return (f"احتمال النموذج الخام {raw}%، أما الدرجة ({score}) فتُحصر في نطاق الحكم النهائي «{LEVELS[level][0]}» ({lo}–{hi}). "
            "الحكم يستند إلى عتبات النموذج والأدلة الأخرى لا إلى الاحتمال وحده، لذلك لا يوجد تعارض بين الرقمين.")


def is_block_page(facts):
    """The fetched 'page' is a WAF / CAPTCHA / bot-check / error page, not the site itself (also recognises scans stored before the flag existed)."""
    from ..analysis.content import BLOCK_PAGE_RE
    if (facts or {}).get("blocked_page"):
        return True
    t = ((facts or {}).get("title") or "").lower()
    return bool(t) and bool(BLOCK_PAGE_RE.search(t)) and (facts.get("text_chars") or 0) < 1500


def infra_view(infra):
    """Facts from the infrastructure layer that do not depend on the page body: -> (lines shown as 'checked', list of red flags)."""
    lines, bad = [], []
    if not infra or infra.get("status") != "ok":
        return lines, bad
    t, w = infra.get("tls") or {}, infra.get("whois") or {}
    if t.get("status") == "ok":
        org = t.get("org")
        lines.append(f"شهادة TLS: من {t.get('issuer') or '—'} " + (f"لجهة موثّقة «{org}»" if org else "(تحقق نطاق فقط، بلا اسم جهة)")
                     + f"، عمرها {t.get('age_days')} يوم، " + ("وتغطي هذا المضيف" if t.get("covers_host") else "ولا تغطي هذا المضيف"))
        if not t.get("covers_host"):
            bad.append("شهادة TLS لا تغطي المضيف")
        if t.get("expired"):
            bad.append("شهادة TLS منتهية")
    if w.get("status") == "ok" and w.get("age_days") is not None:
        lines.append(f"عمر تسجيل النطاق: {w['age_days']} يوم")
        if w["age_days"] < 180:
            bad.append(f"النطاق حديث التسجيل ({w['age_days']} يوم)")
    return lines, bad


def combined_assessment(c, G, V, reputable, infra=None):
    """Separate results (content / link+domain) and one explicit combined verdict with what was and was not checked.
    Never treats a block page as content, never calls an unknown domain safe, and a reputable domain is only supportive evidence: it
    cannot override hostile evidence found in the page or the link. When the page could not be read, TLS certificate and domain age
    (infra layer) are added; red flags there make an unknown domain Suspicious, good signs never make it Safe on their own."""
    facts = (c or {}).get("facts") or {}
    ok = (c or {}).get("status") == "ok" and not G.get("blocked")
    ev = (c or {}).get("evidence") or []
    hostile = any(e.get("severity") in ("critical", "high") for e in ev) or ((c or {}).get("score") or 0) >= 30
    rank = {"Safe": 0, "Unknown": 1, "Suspicious": 2, "Dangerous": 3}
    checked, missing = ["الرابط (نموذج الرابط وقواعده)"], []
    checked.append("سمعة النطاق: " + ("ضمن أشهر 3000 نطاق وليس موقع نشر مفتوح" if reputable else "غير معروف السمعة"))
    ilines, ibad = infra_view(infra)
    checked.extend(ilines)
    if ok:
        checked.append("محتوى الصفحة (HTML والنماذج والسكربتات والنص)" + (" — من نسخة مؤرشفة" if facts.get("fetched_via") == "archive" else ""))
    else:
        prot = facts.get("protection")
        tried = len(facts.get("fetch_attempts") or [])
        why_na = "الموقع عرض صفحة حجب/تحقق بدل محتواه" if G.get("blocked") else (
            "الموقع" + (f" (محمي بـ {prot})" if prot else "") + " رفض الفحص الآلي" + (f" بعد {tried} محاولات بملفات تعريف مختلفة" if tried > 1 else "")
            if (c or {}).get("status") == "blocked" else "لم يُحمَّل")
        missing.append("محتوى الصفحة: " + why_na + " — لم يُستخدم في الحكم")
    cl, vl = (G.get("level") if ok else None), V.get("level")
    worst = max([x for x in (cl, vl) if x and x != "Unknown"] or ["Unknown"], key=lambda k: rank[k])
    if rank.get(worst, 1) >= 2:
        level, why = worst, "ظهرت أدلة مقلقة في " + ("المحتوى" if cl == worst else "الرابط/النطاق") + ": الحكم الأشد هو المعتمد."
    elif ok and cl == "Safe" and vl in ("Safe", "Unknown"):
        level, why = "Safe", "المحتوى سليم ولا توجد مؤشرات على الرابط" + (" مع سمعة نطاق قوية." if reputable else ".")
    elif ok and cl == "Unknown" and reputable and vl == "Safe" and not hostile:
        level, why = "Safe", "المحتوى غير محسوم بمفرده، لكن النطاق عريق السمعة والرابط سليم ولم يُرصد أي دليل عدائي في الصفحة؛ الاعتماد هنا على السمعة وغياب الأدلة، وليس على المحتوى وحده."
    elif not ok and reputable and vl == "Safe" and not ibad:
        level, why = "Safe", "على مستوى الرابط والنطاق فقط: نطاق عريق السمعة بلا مؤشرات على الرابط" + (" وشهادة TLS سليمة." if any(x.startswith("شهادة TLS") for x in ilines) else ".") + " المحتوى لم يُفحص."
    elif not ok and not reputable and ibad:
        level, why = "Suspicious", "المحتوى لم يُفحص، والنطاق غير معروف السمعة، وفحص البنية وجد: " + "؛ ".join(ibad) + "."
    else:
        level, why = "Unknown", "الأدلة المتاحة لا تكفي لحكم موثوق" + ("" if ok else " (المحتوى لم يُفحص والنطاق غير معروف السمعة)") + "."
        if not ok and not reputable and ilines:
            why += " مؤشرات البنية (الشهادة وعمر النطاق) لا تُنذر بخطر، لكنها لا تكفي لوصفه «آمنًا»: صفحات التصيد قد تحجب أدوات الفحص أيضًا."
    if level == "Safe":
        score = min(V.get("score", 0), G.get("score", 0) if ok else 99, 29)
    else:
        lo, hi = RANGES[level]
        score = max(lo, min(hi, max([x for x in ((G.get("score") if ok else None), V.get("score")) if x is not None] or [0])))
    return {"level": level, "score": score, "why": why, "checked": checked, "missing": missing, "content_checked": ok}


def content_gauge(c):
    """Verdict level + score for the PAGE CONTENT result only (content-only model + rule evidence; no URL/domain information)."""
    if (c or {}).get("status") != "ok":
        return {"level": "Unknown", "score": gauge_score("Unknown"), "label": LEVELS["Unknown"][0], "prob": None, "score_note": score_note("Unknown", gauge_score("Unknown"), None)}
    po, rules = c.get("page_only"), c.get("score") or 0
    prob = po["prob_phishing"] if po else (c.get("model") or {}).get("prob_phishing")
    dec = po["decision"] if po else None
    crit = any(e.get("severity") == "critical" for e in c.get("evidence") or [])
    high = any(e.get("severity") in ("critical", "high") for e in c.get("evidence") or [])
    if c.get("trusted_host") and not high and rules < 30:
        level = "Safe"                      # served from the brand's own HTTPS sign-in host, nothing hostile in code or behaviour
    elif crit or rules >= 60 or dec == "phishing":
        level = "Dangerous" if (crit or rules >= 60 or (prob or 0) >= 0.7) else "Suspicious"
    elif rules >= 30 or (dec is None and (prob or 0) >= 0.5):
        level = "Suspicious"
    elif dec == "legit" or (dec is None and prob is not None and prob < 0.3 and rules < 30):
        level = "Safe"
    else:
        level = "Unknown"
    facts = c.get("facts") or {}
    blocked = is_block_page(facts) and not high
    no_capture = level == "Dangerous" and not crit and not high and rules < 60 and facts.get("n_password") == 0 and not facts.get("n_forms")
    if blocked:
        level = "Unknown"
    elif no_capture:
        level = "Suspicious"
    sc = gauge_score(level, prob, rules)
    note = score_note(level, sc, prob)
    if blocked:
        note = ("الموقع رفض الفحص الآلي وأظهر صفحة حجب/تحقق (وليس محتواه الحقيقي)، فلا يمكن الحكم على المحتوى. "
                "لا يعني هذا أنه آمن ولا خطِر؛ جرّب تحليل الرابط أو افتح الصفحة بنفسك بحذر.")
    elif no_capture:
        note = (f"احتمال النموذج مرتفع ({round((prob or 0) * 100)}%) لأن الصفحة تقلّد علامة/تصميم معروف، لكنها لا تحتوي حقل كلمة مرور ولا نموذجًا لجمع بيانات "
                "ولا سلوكًا عدائيًا، فلا يوجد ما يسرق بيانات المستخدم. صُنّفت «مشبوه» لا «خطر» حتى يظهر دليل على جمع بيانات أو خداع.")
    if c.get("trusted_host") and level == "Safe":
        note = (f"الحكم «آمن» مبني على أن الصفحة تُخدَّم من عنوان تسجيل الدخول الرسمي لـ {c['trusted_host']} عبر HTTPS مع غياب أي دليل عدائي. "
                f"احتمال النموذج الخام ({round((prob or 0) * 100)}%) يعكس أن صفحات الدخول تشبه صفحات التصيد في بنيتها ولا يعني خطرًا هنا.")
    if bool(facts.get("js_shell")) and level == "Unknown":
        note += (" سبب نقص الأدلة: الصفحة «قشرة JavaScript» (HTML الأصلي يكاد يخلو من المحتوى لأن الصفحة تُبنى بالجافاسكربت)، "
                 "والتحليل هنا يعتمد على HTML الثابت فقط، لذلك لا يمكن الحكم على ما تعرضه بعد التشغيل.")
    return {"level": level, "score": sc, "label": LEVELS[level][0], "prob": None if blocked else prob, "score_note": note, "blocked": blocked}


def qr_gauge(analysis):
    """Level for a decoded QR payload from its own evidence (before / without scanning the link inside)."""
    sev = {e.get("severity") for e in (analysis or {}).get("evidence") or []}
    if sev & {"critical", "high"}:
        level = "Dangerous"
    elif "medium" in sev:
        level = "Suspicious"
    elif (analysis or {}).get("urls"):
        level = "Unknown"          # a link inside the code has not been scanned yet
    else:
        level = "Safe"
    return {"level": level, "score": gauge_score(level), "label": LEVELS[level][0]}
