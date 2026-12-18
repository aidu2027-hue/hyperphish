"""Evidence engine: ONE general assessment of any URL from independent families of evidence. No site lists, no per-domain exceptions.

How it decides
  * Every family that could be examined reports a log-likelihood ratio (LLR: > 0 pushes toward phishing, < 0 toward legitimate) and is
    shown with its reason. Families that could not be examined report nothing and are listed as "not examined" (they lower the confidence).
  * The posterior is sigmoid(sum of LLRs); the prior is even odds because the learned models were trained on roughly balanced data.
  * Being famous is not a family: popularity is only an input INSIDE the learned URL model, so a link-only judgement is capped when the page
    could not be read, and "Safe" needs at least TWO positive signals that do not both come from the link.
  * A refusal to be scanned (HTTP 403, CAPTCHA, WAF page) carries no LLR by itself: it is neither a sign of safety nor of phishing. It lowers
    the coverage, and only in combination with another real red flag (a very young domain) does it add a small cloaking suspicion.
  * Hard evidence (threat-feed hit, critical page behaviour, VirusTotal consensus, brand look-alike, brand favicon on a foreign domain,
    a login form that posts to another site) sets a floor on the verdict that no amount of good reputation can lift.

The LLR magnitudes of the non-learned families are conservative design choices (written below and shown to the user); they are NOT fitted to
data. The learned parts (URL model, content model, fusion) are the team's trained models. Confidence says how much of the picture was seen;
it is not a claimed accuracy.
"""

import math

RANGES = {"Safe": (0, 29), "Unknown": (30, 49), "Suspicious": (50, 74), "Dangerous": (75, 100)}

# domain maturity (age in days of the registered domain) -> LLR. Phishing domains are overwhelmingly young; old domains can still be compromised.
AGE_TABLE = ((30, 2.0), (90, 1.5), (180, 1.0), (365, 0.3), (730, -0.2), (1825, -0.6), (3650, -1.0), (10 ** 9, -1.3))


def _logit(p):
    p = min(max(float(p), 1e-4), 1 - 1e-4)
    return math.log(p / (1 - p))


def _clip(x, lo, hi):
    return max(lo, min(hi, x))


def content_state(c):
    """ok | thin (empty JavaScript shell / almost no text) | archive | blocked (refused or a block/CAPTCHA page) | unavailable."""
    if not c:
        return "unavailable"
    st = c.get("status")
    if st == "blocked":
        return "blocked"
    if st != "ok":
        return "unavailable"
    from ..services.url_view import is_block_page
    f = c.get("facts") or {}
    ev = c.get("evidence") or []
    if is_block_page(f) and not any(e.get("severity") in ("critical", "high") for e in ev):
        return "blocked"
    if f.get("fetched_via") == "archive":
        return "archive"
    if f.get("js_shell") or (f.get("text_chars") or 0) < 150:
        return "thin"
    return "ok"


def _fam(key, title, state, llr, detail, weight=0.0, positive=False):
    return {"key": key, "title": title, "state": state, "llr": round(llr, 2), "detail": detail, "weight": weight, "positive": positive}


def _dir(llr):
    return "risk" if llr >= 0.5 else "safe" if llr <= -0.5 else "neutral"


def assess(layers):
    """layers: the stored scan layers (url, lookalike, content, visual, infra, intel, vt, fusion). -> dict (JSON-serialisable)."""
    u, c = layers.get("url") or {}, layers.get("content") or {}
    inf, intel, vt = layers.get("infra") or {}, layers.get("intel") or {}, layers.get("vt") or {}
    lk, vis, fusion = layers.get("lookalike") or {}, layers.get("visual") or {}, layers.get("fusion")
    cs = content_state(c)
    readable = cs in ("ok", "thin", "archive")
    rel = {"ok": 1.0, "archive": 0.7, "thin": 0.5}.get(cs, 0.0)
    fams, hard_danger, hard_susp = [], [], []

    # ---- 1. learned judgement: link (+ page when it could be read)
    p_url = u.get("prob_phishing") if u.get("status") == "ok" else None
    po = c.get("page_only") or {}
    p_page = po.get("prob_phishing") if po else ((c.get("model") or {}).get("prob_phishing") if readable else None)
    link_benign = p_url is not None and p_url < 0.1
    if fusion and readable:
        pf = fusion.get("prob_phishing")
        llr = _clip(_logit(pf), -5, 5) * (0.6 + 0.4 * rel)
        fams.append(_fam("learned", "الحكم المتعلَّم (الرابط + المحتوى)", _dir(llr), llr,
                         f"احتمال التصيد {pf:.0%} من نموذج دمج الرابط والمحتوى" + ("" if cs == "ok" else " — موثوقيته أقل لأن الصفحة " + {"thin": "شبه فارغة (تُبنى بالجافاسكربت)", "archive": "من نسخة مؤرشفة"}[cs]),
                         weight=0.55 if cs == "ok" else 0.4))
    elif p_url is not None:
        lo = -4.0 if readable else -2.5          # a link-only judgement may not by itself prove safety: new domains have clean-looking links
        # On a platform where anyone can publish (vercel.app, github.io, Google Docs...) the URL model's score mostly reflects the
        # platform's mixed population, not this site: it may hint, never carry a verdict on its own.
        llr = _clip(_logit(p_url), lo, 0.7 if u.get("shared_platform") else 4)
        if readable and p_page is not None:
            llr += rel * _clip(_logit(p_page), -3, 3)
        det = f"احتمال التصيد من الرابط {p_url:.0%}" + (f" ومن المحتوى {p_page:.0%}" if readable and p_page is not None else "")
        if not readable:
            det += " (المحتوى غير متاح فقوة دليل الرابط وحده محدودة بسقف)"
        fams.append(_fam("learned", "الحكم المتعلَّم (" + ("الرابط + المحتوى" if readable else "الرابط وحده") + ")", _dir(llr), llr, det,
                         weight=0.3 + (0.25 * rel if readable else 0)))
    else:
        fams.append(_fam("learned", "الحكم المتعلَّم", "na", 0, "نموذج الرابط غير متاح", 0))
    cov_learned = fams[-1]["weight"]

    # ---- 2. what the page does (rule evidence): only high / critical evidence moves the verdict; the model already saw the rest
    behaviour = [e for e in (c.get("evidence") or []) if e.get("severity") in ("critical", "high") and readable]
    if readable:
        llr = sum(6.0 if e["severity"] == "critical" else 3.5 for e in behaviour)
        if (c.get("score") or 0) >= 60:
            llr += 2.0
        llr = min(llr, 8.0) * (1.0 if cs == "ok" else 0.7)
        crit = [e for e in behaviour if e["severity"] == "critical"]
        if crit:
            hard_danger.append(crit[0].get("description", "سلوك خبيث حرج في الصفحة"))
        elif behaviour:
            hard_susp.append(behaviour[0].get("description", "سلوك مقلق في الصفحة"))
        fams.append(_fam("behaviour", "سلوك الصفحة (نماذج، إرسال بيانات، انتحال)", _dir(llr) if behaviour else "neutral", llr,
                         "؛ ".join(e.get("description", "") for e in behaviour[:2]) if behaviour else "لم تُرصد سلوكيات عدائية قوية في كود الصفحة", 0.0))
    else:
        fams.append(_fam("behaviour", "سلوك الصفحة", "na", 0, "الصفحة لم تُقرأ، فلا يمكن فحص سلوكها", 0))

    # ---- 3. threat intelligence
    hits = intel.get("hits") or []
    vm = vt.get("malicious") or 0 if vt.get("status") == "ok" else 0
    if hits:
        hard_danger.append("مُدرج في " + "، ".join(sorted({h["source"] for h in hits})))
    if vm >= 3:
        hard_danger.append(f"{vm} محرك في VirusTotal يصنّفه ضارًا")
    llr_i = 8.0 if hits else (5.0 if vm >= 3 else 2.0 if vm >= 1 else 0.0)
    avail_i = isinstance(intel, dict) and bool(intel) and intel.get("status") != "error"
    fams.append(_fam("intel", "استخبارات التهديدات", ("risk" if llr_i else "neutral") if avail_i else "na", llr_i,
                     ("مُدرج في مصادر التهديدات" if hits else f"{vm} محرك في VirusTotal يصنّفه ضارًا" if vm else "غير مُدرج في المصادر التي فُحصت") if avail_i else "لم تُفحص مصادر التهديدات", 0.1 if avail_i else 0))

    # ---- 4. domain maturity (registration age)
    w, t = inf.get("whois") or {}, inf.get("tls") or {}
    age = w.get("age_days") if w.get("status") == "ok" else None
    mature = False
    if age is not None:
        llr_a = next(v for lim, v in AGE_TABLE if age < lim)
        mature = age >= 730
        fams.append(_fam("age", "عمر تسجيل النطاق", _dir(llr_a), llr_a,
                         f"النطاق مسجَّل منذ {age} يوم" + (" (حديث جدًا؛ معظم نطاقات التصيد حديثة)" if age < 180 else " (قديم؛ لا يضمن السلامة فقد تُخترق المواقع القديمة)" if age >= 730 else ""),
                         0.15, positive=mature))
    else:
        fams.append(_fam("age", "عمر تسجيل النطاق", "na", 0, "تعذّر الحصول على تاريخ التسجيل", 0))

    # ---- 5. TLS certificate
    org_tls = False
    if t.get("status") == "ok":
        llr_t, bits = 0.0, []
        if not t.get("covers_host"):
            llr_t += 2.0
            bits.append("الشهادة لا تغطي اسم هذا المضيف")
        if t.get("expired"):
            llr_t += 1.0
            bits.append("الشهادة منتهية")
        if t.get("org"):
            llr_t -= 0.8
            org_tls = t.get("covers_host") and not t.get("expired")
            bits.append(f"شهادة موثّقة المؤسسة (OV/EV) باسم «{t['org']}» من {t.get('issuer') or '—'}")
        elif not bits:
            bits.append(f"شهادة تحقق نطاق (DV) من {t.get('issuer') or '—'}، عمرها {t.get('age_days')} يوم — لا تثبت هوية صاحب الموقع")
        fams.append(_fam("tls", "شهادة TLS", _dir(llr_t), llr_t, "؛ ".join(bits), 0.10, positive=bool(org_tls)))
    else:
        fams.append(_fam("tls", "شهادة TLS", "na", 0, "تعذّر فحص الشهادة", 0))

    # ---- 6. look-alike domain (typosquatting / homoglyph); softened for old domains where "brand + word" is usually a real subsidiary
    lev = [e for e in (lk.get("evidence") or [])]
    llr_l = 0.0
    for e in lev:
        base = 3.0 if e.get("severity") == "high" else 1.5
        llr_l += base * (0.3 if (age is not None and age >= 1095 and e.get("severity") != "high") else 1.0)
    llr_l = min(llr_l, 4.5)
    if any(e.get("severity") == "high" for e in lev):
        hard_susp.append(lev[0].get("description", "النطاق يقلّد علامة معروفة"))
    fams.append(_fam("lookalike", "تقليد أسماء النطاقات", ("risk" if llr_l >= 0.5 else "neutral") if lk else "na", llr_l,
                     lev[0].get("description", "") if lev else "لا يشبه اسمًا محميًا بتغيير حرف أو حروف متشابهة" if lk else "لم يُفحص", 0.10 if lk else 0))

    # ---- 7. visual brand impersonation (brand favicon on a domain the brand does not own)
    vev = vis.get("evidence") or []
    if vev:
        hard_susp.append(vev[0].get("description", "انتحال بصري لعلامة"))
        fams.append(_fam("visual", "التحليل البصري", "risk", 4.0, vev[0].get("description", ""), 0))
    elif vis.get("status") == "ok":
        fams.append(_fam("visual", "التحليل البصري", "neutral", 0, "لا انتحال بصري لعلامة معروفة", 0))

    # ---- 8. access: refusal / empty page is an observation, not evidence. Only with a real red flag does it add a (small) cloaking suspicion.
    young = age is not None and age < 180
    if cs in ("blocked", "unavailable"):
        llr_x = 1.0 if (cs == "blocked" and young) else 0.0
        prot = (c.get("facts") or {}).get("protection")
        det = {"blocked": "الموقع" + (f" (محمي بـ {prot})" if prot else "") + " منع الفحص الآلي ولم تُقرأ صفحته؛ المنع وحده ليس دليل خطر ولا أمان",
               "unavailable": "تعذّر تحميل الصفحة (" + (c.get("reason") or "لا استجابة") + ")؛ هذا وحده ليس دليل خطر ولا أمان"}[cs]
        if llr_x:
            det += "، لكن مع نطاق حديث التسجيل يرتفع احتمال أن الموقع يحجب أدوات الفحص عمدًا (cloaking)"
        fams.append(_fam("access", "الوصول إلى الصفحة", "risk" if llr_x else "neutral", llr_x, det, 0))
    elif cs == "thin":
        fams.append(_fam("access", "الوصول إلى الصفحة", "neutral", 0, "الصفحة قشرة جافاسكربت: HTML الأصلي شبه فارغ فالقراءة الثابتة ترى القليل", 0))
    elif cs == "archive":
        fams.append(_fam("access", "الوصول إلى الصفحة", "neutral", 0, "الموقع يمنع الفحص الآلي؛ فُحصت نسخة مؤرشفة قد تختلف عن الصفحة الحية", 0))

    # ---- combine
    logit = sum(f["llr"] for f in fams)
    post = 1 / (1 + math.exp(-logit))
    pos_fams = sum(1 for f in fams if f["llr"] >= 1.0)
    pos_signals = [n for n, ok in (("link", link_benign), ("content", cs == "ok" and not behaviour and (p_page is None or p_page < 0.3)),
                                    ("mature_domain", mature), ("org_certificate", org_tls)) if ok]
    cov = round(min(1.0, sum(f["weight"] for f in fams)), 2)
    risk_sum = sum(f["llr"] for f in fams if f["llr"] > 0)
    safe_sum = -sum(f["llr"] for f in fams if f["llr"] < 0)
    conflict = risk_sum >= 1.5 and safe_sum >= 1.5
    absl = abs(logit)
    conf = "high" if (cov >= 0.75 and absl >= 2.5) else "medium" if (cov >= 0.55 and absl >= 1.5) else "low"
    if not readable and conf == "high":
        conf = "medium"                          # the page itself was never seen
    if conflict and conf != "low":
        conf = {"high": "medium", "medium": "low"}[conf]
    if hard_danger:
        conf = "high" if cov >= 0.4 else "medium"

    if hard_danger or post >= 0.95 or (post >= 0.85 and pos_fams >= 2):
        level = "Dangerous"
    elif hard_susp or post >= 0.5:
        level = "Suspicious"
    elif post <= 0.15 and len(pos_signals) >= 2 and conf != "low":
        level = "Safe"
    else:
        level = "Unknown"
    platform_cap = False
    if level == "Dangerous" and u.get("shared_platform") and not hard_danger:
        # A page hosted on a platform where anyone can publish (github.io, vercel.app, netlify.app...) needs an independent hard indicator
        # to be called dangerous: a form that sends data to another site, card fields, a threat-feed or VirusTotal hit, credential words
        # in the host name, or a look-alike domain. A brand name plus a password box alone also describes tutorials and "clone" projects.
        hard_types = {"external_login_form", "card_fields", "exfiltration_endpoint", "mailto_form", "obfuscated_script", "hidden_iframe"}
        page_hard = any(e.get("type") in hard_types for e in (c.get("evidence") or []))
        host_hard = any(e.get("type") == "credential_words_in_host" for e in (u.get("evidence") or []))
        if not (page_hard or host_hard or hard_susp and any("يقلّد" in h or "انتحال بصري" in h for h in hard_susp)):
            level, platform_cap = "Suspicious", True
    lo, hi = RANGES[level]
    score = max(lo, min(hi, round(post * 100)))

    reasons = sorted([f for f in fams if f["state"] != "na" and abs(f["llr"]) >= 0.5], key=lambda f: -abs(f["llr"]))
    top = "؛ ".join(f"{f['title']}: {f['detail']}" for f in reasons[:3])
    unseen = [f["title"] for f in fams if f["state"] == "na"] + (["محتوى الصفحة"] if not readable else [])
    why = {
        "Dangerous": "أدلة قوية على التصيد" + (f": {top}" if top else ""),
        "Suspicious": "أدلة مقلقة لا تكفي للجزم" + (f": {top}" if top else ""),
        "Safe": f"لا توجد أدلة عدائية، ويدعم السلامة أكثر من دليل مستقل ({len(pos_signals)})" + (f": {top}" if top else ""),
        "Unknown": "الأدلة المتاحة لا ترجّح السلامة ولا الخطر بثقة كافية" + (f". أقوى ما ظهر: {top}" if top else ""),
    }[level]
    if platform_cap:
        why += ". ملاحظة: الصفحة على منصة يستضيف عليها الجميع صفحاتهم، ولا يوجد مؤشر حاسم (نموذج يرسل لموقع آخر، حقول بطاقة، إدراج في مصدر تهديد، كلمات دخول في اسم المضيف)، فلا يُجزم بالخطورة"
    if level == "Safe" and not readable:
        why += ". تنبيه: لم تُقرأ صفحة الموقع، فالحكم يعتمد على الرابط والنطاق والشهادة فقط"
    if level == "Unknown" and len(pos_signals) < 2 and post <= 0.15:
        why += ". السبب: دليل سلامة مستقل واحد فقط (يلزم اثنان على الأقل)"
    checked = []
    for f in fams:
        if f["state"] != "na":
            checked.append(f"{f['title']}: {f['detail']}")
    if readable:
        checked.insert(0, "محتوى الصفحة" + (" (نسخة مؤرشفة)" if cs == "archive" else " (قشرة جافاسكربت شبه فارغة)" if cs == "thin" else " (HTML والنماذج والسكربتات والنص)"))
    missing = []
    if not readable:
        prot = (c.get("facts") or {}).get("protection")
        tried = len((c.get("facts") or {}).get("fetch_attempts") or [])
        missing.append("محتوى الصفحة: " + ("الموقع" + (f" (محمي بـ {prot})" if prot else "") + " منع الفحص الآلي" + (f" بعد {tried} محاولات بملفات تعريف مختلفة" if tried > 1 else "")
                                           if cs == "blocked" else "تعذّر التحميل") + " — لم يُستخدم في الحكم")
    missing += [f"{f['title']}: {f['detail']}" for f in fams if f["state"] == "na"]
    return {"level": level, "score": score, "posterior": round(post, 4), "log_odds": round(logit, 2),
            "confidence": conf, "coverage": cov, "why": why, "families": fams, "positive_signals": pos_signals,
            "hard_danger": hard_danger, "hard_suspicious": hard_susp, "checked": checked, "missing": missing,
            "content_checked": readable, "content_state": cs, "unseen": unseen}
