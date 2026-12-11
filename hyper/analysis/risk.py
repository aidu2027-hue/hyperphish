"""Risk engine v2: explainable points over all layers.

Weights are design choices (written here, shown to the user), not learned.
The learned fusion model (week 2) is trained to replace them.
"""

HARD_URL_EVIDENCE = {"is_ip", "has_at", "has_punycode"}


def combine(url_layer, content, infra, vt, intel, lookalike=None, fusion=None, visual=None):
    score, why = 0, []
    url_ev = {e["type"] for e in url_layer.get("evidence", [])}
    trusted = "domain_reputation" in url_ev
    page_ev = {e["type"] for e in (content or {}).get("evidence", [])}
    infra_ev = {e["type"] for e in (infra or {}).get("evidence", [])}

    # 1) URL model
    if fusion:
        p, d = fusion["prob_phishing"], fusion["decision"]
        cm = (content or {}).get("model") or {}
        why.append(("نموذج الرابط", f"احتمال تصيد {(url_layer.get('prob_phishing') or 0):.0%}", "info"))
        why.append(("نموذج المحتوى", f"احتمال تصيد {cm.get('prob_phishing', 0):.0%}", "info"))
        if d == "phishing":
            score += 45 + (10 if p >= 0.95 else 0)
            why.append(("الدمج المتعلَّم + Conformal", f"تصيد ({p:.0%}) — مجموعة التنبؤ {{phishing}}", "bad"))
        elif d == "unknown":
            score += 15
            why.append(("الدمج المتعلَّم + Conformal", f"غير محسوم ({p:.0%}) — الأدلة لا تكفي بثقة 95%", "warn"))
        else:
            why.append(("الدمج المتعلَّم + Conformal", f"سليم ({p:.0%}) — مجموعة التنبؤ {{legit}}", "good"))
    elif url_layer.get("status") == "ok":
        p = url_layer.get("prob_phishing") or 0
        d = url_layer.get("decision")
        if d == "phishing":
            score += 40 + (10 if p >= 0.95 else 0)
            why.append(("نموذج الرابط", f"تصيد ({p:.0%})", "bad"))
        elif d == "unknown":
            score += 15
            why.append(("نموذج الرابط", f"غير متأكد ({p:.0%})", "warn"))
        else:
            why.append(("نموذج الرابط", "سليم" + (" — دومين موثوق" if trusted else f" ({p:.0%})"), "good"))
    if url_ev & HARD_URL_EVIDENCE:
        score += 15

    # 2) threat-intel feeds
    if intel and intel.get("hits"):
        score += 60
        why.append(("استخبارات التهديدات", "مُدرج في " + "، ".join(sorted({h["source"] for h in intel["hits"]})), "bad"))

    # 3) page content
    cs = (content or {}).get("score", 0)
    if (content or {}).get("status") == "ok":
        score += min(cs, 60)
        lvl = "bad" if cs >= 60 else "warn" if cs >= 30 else "good"
        why.append(("محتوى الصفحة", f"{content.get('verdict')} ({cs} نقطة)", lvl))
    elif content:
        why.append(("محتوى الصفحة", content.get("reason") or content.get("verdict"), "info"))

    # 4) infrastructure
    if "new_domain" in infra_ev:
        score += 15
    elif "young_domain" in infra_ev:
        score += 5
    if "certificate_mismatch" in infra_ev:
        score += 5
    if infra and infra.get("whois", {}).get("age_days") is not None:
        why.append(("البنية التحتية", f"عمر الدومين {infra['whois']['age_days']} يوم",
                    "warn" if infra_ev & {"new_domain", "young_domain"} else "good"))

    # 5) VirusTotal
    if vt and vt.get("status") == "ok":
        m = vt["malicious"]
        score += 70 if m >= 5 else 50 if m >= 3 else 25 if m >= 1 else 0
        score += 10 if vt["suspicious"] else 0
        why.append(("VirusTotal", f"{m} ضار / {vt['suspicious']} مشبوه من {vt['engines']} محرك",
                    "bad" if m >= 3 else "warn" if m or vt["suspicious"] else "good"))
    elif vt:
        why.append(("VirusTotal", vt.get("note") or "غير متاح", "info"))

    # 6) look-alike domain (typosquatting / homoglyphs)
    lk = (lookalike or {}).get("evidence", [])
    if lk:
        high = any(e["severity"] == "high" for e in lk)
        score += 20 if high else 8
        why.append(("تقليد الدومين", lk[0]["description"], "bad" if high else "warn"))

    # 7) visual brand impersonation (favicon of a brand on a domain the brand does not own)
    vis_ev = (visual or {}).get("evidence") or []
    if vis_ev:
        score += 30
        why.append(("التحليل البصري", vis_ev[0]["description"], "bad"))
    elif (visual or {}).get("status") == "ok" and (visual or {}).get("brand"):
        why.append(("التحليل البصري", visual.get("note", ""), "good"))

    hard_page = page_ev & {"exfiltration_endpoint", "external_login_form", "brand_impersonation_text"}
    if vis_ev:
        hard_page = hard_page | {"visual_brand_impersonation"}
    vt_bad = bool(vt and vt.get("status") == "ok" and vt["malicious"] >= 3)
    opinions = sum([
        url_layer.get("status") == "ok" and url_layer.get("decision") != "unknown",
        (content or {}).get("status") == "ok",
        bool(vt and vt.get("status") == "ok"),
        bool(intel and intel.get("hits")),
    ])

    # corroboration: independent groups (URL model / threat intel / page / infrastructure / VirusTotal / look-alike / visual)
    # that each raise real suspicion are stronger together than their sum alone
    grp = {"url": 0, "intel": 60 if (intel and intel.get("hits")) else 0, "page": min(cs, 60) if (content or {}).get("status") == "ok" else 0,
           "infra": 15 if "new_domain" in infra_ev else 5 if "young_domain" in infra_ev else 0,
           "vt": 25 if (vt and vt.get("status") == "ok" and vt["malicious"] >= 1) else 0,
           "lookalike": 20 if lk else 0, "visual": 30 if vis_ev else 0}
    if fusion:
        grp["url"] = 45 if fusion["decision"] == "phishing" else 15 if fusion["decision"] == "unknown" else 0
    elif url_layer.get("status") == "ok":
        grp["url"] = 40 if url_layer.get("decision") == "phishing" else 15 if url_layer.get("decision") == "unknown" else 0
    agreeing = [g for g, v in grp.items() if v >= 25]
    if len(agreeing) >= 3:
        score += 10
        why.append(("تعدد الطبقات", "عدة مصادر مستقلة تتفق على الخطر: " + "، ".join(agreeing), "bad"))
    if trusted and not (url_ev & HARD_URL_EVIDENCE) and not hard_page and not vt_bad and not (intel or {}).get("hits"):
        verdict = "Safe"
    elif score >= 70:
        verdict = "Dangerous"
    elif score >= 40:
        verdict = "Suspicious"
    elif opinions == 0:
        verdict = "Unknown"
    else:
        verdict = "Safe"
    return verdict, min(score, 100), [{"layer": a, "text": b, "level": c} for a, b, c in why]
