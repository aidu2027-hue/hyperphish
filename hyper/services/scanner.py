"""Runs one full scan: URL model first, then content / infrastructure / VirusTotal / feeds in parallel,
then the risk engine. Every scan is stored with its evidence. Dangerous scans open an incident."""

import ipaddress
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from .. import config, db
from ..analysis import assess, content_model, lookalike, content, infra, intent, risk, url_layer, visual, vt
from . import feeds

sys.path.insert(0, config.ROOT)


def normalize(raw):
    url = (raw or "").strip()
    if not url:
        return None
    if re.match(r"^[a-z][a-z0-9+.-]*:(?!\d)", url, re.I) and not re.match(r"^https?://", url, re.I):
        return None                                             # javascript:, data:, ftp: ...
    if "://" not in url[:10]:
        url = "https://" + url
    try:
        p = urlparse(url)
        host = p.hostname or ""
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not host or len(url) > 2000:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if "." not in host and not re.fullmatch(r"\d{8,10}|0x[0-9a-f]+", host):
            return None
    return url


def _finder():
    from ml.pipeline import make_domain_finder
    return make_domain_finder()[0]


SEVERITY = {"Dangerous": "High", "Suspicious": "Medium"}


def scan(raw_url, source="manual", with_vt=True, with_infra=True):
    url = normalize(raw_url)
    if url is None:
        raise ValueError("عنوان ويب غير صالح (http/https فقط).")
    t0 = time.time()
    find = _finder()
    p = urlparse(url)
    host = (p.hostname or "").lower()
    reg = find(host)[0] or host

    layers = {"url": url_layer.analyze(url)}
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_content = pool.submit(content.analyze, url, find)
        f_infra = pool.submit(infra.analyze, host, reg, p.scheme) if with_infra else None
        f_vt = pool.submit(vt.analyze, url) if with_vt else None
        layers["intel"] = feeds.lookup(url, host, reg)
        layers["content"] = f_content.result()
        layers["infra"] = f_infra.result() if f_infra else {"layer": "infra", "status": "skipped", "evidence": []}
        layers["vt"] = f_vt.result() if f_vt else {"layer": "virustotal", "status": "skipped", "note": "not requested"}
    cf0 = layers["content"].get("facts", {})
    if not with_infra and (layers["content"].get("status") != "ok" or cf0.get("js_shell")) and not content.is_internal_host(host):
        # the page body could not be read (refused / unreachable / empty JavaScript shell): collect the evidence that does not depend on it
        # (TLS certificate, domain age, DNS) so the verdict is not just "no data"
        layers["infra"] = infra.analyze(host, reg, p.scheme)
    layers["intent"] = intent.analyze(url, layers["url"], layers["content"])
    layers["content"].pop("page_text", None)                  # used by the intent model only; not stored
    cf = layers["content"].get("facts", {})
    if layers["content"].get("status") == "ok":
        layers["visual"] = visual.analyze(cf.get("final_url") or url, cf.get("favicon_url"), cf.get("page_reg") or reg)
    else:
        layers["visual"] = {"layer": "visual", "status": "skipped", "note": "لم يتم تحميل الصفحة.", "evidence": []}
    vis_flag = int(bool(layers["visual"].get("evidence")))

    layers["lookalike"] = lookalike.analyze(reg)          # always checked: popularity does not exempt a domain (the engine softens old domains)
    cm = (layers["content"].get("model") or {})
    p_url = layers["url"].get("prob_phishing") if layers["url"].get("status") == "ok" else None
    layers["fusion"] = None
    pf = layers["content"].pop("page_feats_v2", None)       # bulky; only needed here
    if "prob_phishing" in cm and pf:
        layers["content"]["page_only"] = content_model.stack_content(cm.get("prob_phishing"), pf)    # no URL information
    if "prob_phishing" in cm:
        layers["fusion"] = (content_model.stack(p_url, cm.get("prob_phishing"), pf, vis_flag) if pf else None) \
            or content_model.fuse(p_url, cm.get("prob_phishing"), vis_flag)
    _v, _s, summary = risk.combine(layers["url"], layers["content"], layers["infra"], layers["vt"],
                                   layers["intel"], layers["lookalike"], layers["fusion"], layers["visual"])      # per-layer explanations
    A = assess.assess(layers)                                  # THE verdict: independent evidence families + confidence (no site lists)
    layers["assessment"] = A
    verdict, score = A["level"], A["score"]
    summary = [{"layer": "الحكم المجمّع", "text": f"{A['why']} (ثقة {({'high': 'عالية', 'medium': 'متوسطة', 'low': 'منخفضة'})[A['confidence']]}، تغطية الأدلة {A['coverage']:.0%})",
                "level": {"Safe": "good", "Unknown": "info", "Suspicious": "warn", "Dangerous": "bad"}[verdict]}] + summary
    _facts = (layers["content"] or {}).get("facts") or {}
    _deceptive = bool((layers["lookalike"] or {}).get("matches")) or bool(_facts.get("external_login_forms")) \
        or any(e.get("type") == "brand_not_owner" for e in (layers["url"] or {}).get("evidence") or []) \
        or bool((layers["intel"] or {}).get("hits")) or bool((layers["vt"] or {}).get("malicious")) \
        or any(e.get("severity") in ("critical", "high") for e in (layers["content"] or {}).get("evidence") or [])
    layers["intent"] = intent.assess(layers["intent"], verdict, deceptive=_deceptive)      # intent is separate from risk and needs evidence
    if layers["intent"].get("assessment") == "insufficient" and (layers["content"] or {}).get("status") != "ok":
        layers["intent"]["note"] = ("لم تُحمَّل الصفحة (محجوبة أو غير متاحة)، فلا يوجد محتوى لتحديد ما يريده المهاجم؛ "
                                    "الحكم هنا مبني على الرابط والبنية التحتية والاستخبارات، لا على سلوك الصفحة.")
    evidence = []
    for name in ("url", "lookalike", "content", "visual", "infra"):
        for e in layers[name].get("evidence", []) or []:
            e = dict(e)
            e.setdefault("observed_in", name)
            evidence.append(e)
    for h in layers["intel"].get("hits", []):
        evidence.append({"type": "threat_feed", "severity": "critical", "observed_in": "threat_intel",
                         "description": f"الـ {h['type']} مُدرج في مصدر التهديدات {h['source']} (آخر ظهور {h['last_seen']})."})
    if layers["vt"].get("status") == "ok" and layers["vt"]["malicious"]:
        evidence.append({"type": "virustotal", "severity": "high", "observed_in": "threat_intel",
                         "description": f"{layers['vt']['malicious']} محرك في VirusTotal يصنّف هذا الرابط كضار."})

    record = {
        "url": url, "host": host, "reg_domain": reg, "ip": layers["infra"].get("ip"),
        "verdict": verdict, "score": score, "source": source, "layers": layers, "evidence": evidence,
        "summary": summary, "fingerprint": layers["content"].get("fingerprint"),
        "duration_ms": int((time.time() - t0) * 1000),
    }
    record["id"] = db.save_scan(record)
    if config.AUTO_INCIDENT and verdict in SEVERITY:
        _g = intent.goals(layers["intent"])
        cat = (_g[0]["name"] if _g else "تصيد")
        if verdict == "Dangerous" or layers["intel"].get("hits"):
            iid = db.create_incident(f"رابط {'خطير' if verdict == 'Dangerous' else 'مشبوه'}: {host}",
                                     "Critical" if score >= 90 else SEVERITY[verdict],
                                     cat, f"فُتحت تلقائيًا من الفحص #{record['id']} (الدرجة {score}).",
                                     record["id"])
            record["incident_id"] = iid
    return record
