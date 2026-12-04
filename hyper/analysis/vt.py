"""Layer: VirusTotal API v3. A failure is reported as 'unavailable', never as 'no threat'."""

import base64
import time

import requests

from .. import config

BASE = "https://www.virustotal.com/api/v3"
WAIT = 15


def analyze(url):
    out = {"layer": "virustotal", "status": "unavailable", "malicious": 0, "suspicious": 0, "harmless": 0,
           "engines": 0, "note": "", "names": []}
    if not config.VT_API_KEY:
        out["note"] = "لا يوجد مفتاح VirusTotal في ملف .env (VT_API_KEY)."
        return out
    h = {"x-apikey": config.VT_API_KEY}
    try:
        uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        r = requests.get(f"{BASE}/urls/{uid}", headers=h, timeout=12)
        if r.status_code == 200:
            attrs = r.json()["data"]["attributes"]
            stats = attrs.get("last_analysis_stats", {})
            results = attrs.get("last_analysis_results", {})
        elif r.status_code == 404:
            r = requests.post(f"{BASE}/urls", headers=h, data={"url": url}, timeout=12)
            if r.status_code != 200:
                out["note"] = f"فشل إرسال الرابط (HTTP {r.status_code})."
                return out
            aid = r.json()["data"]["id"]
            stats, results, end = None, {}, time.time() + WAIT
            while time.time() < end:
                time.sleep(2)
                a = requests.get(f"{BASE}/analyses/{aid}", headers=h, timeout=12)
                if a.status_code == 200 and a.json()["data"]["attributes"].get("status") == "completed":
                    stats = a.json()["data"]["attributes"].get("stats", {})
                    results = a.json()["data"]["attributes"].get("results", {})
                    break
            if stats is None:
                out["note"] = "لم يكتمل التحليل في الوقت المحدد."
                return out
        elif r.status_code == 429:
            out["note"] = "تم الوصول لحد الاستخدام المجاني في VirusTotal."
            return out
        else:
            out["note"] = f"خطأ من VirusTotal (HTTP {r.status_code})."
            return out
    except (requests.RequestException, KeyError, ValueError) as e:
        out["note"] = f"VirusTotal غير متاح ({type(e).__name__})."
        return out
    flagged = sorted(k for k, v in (results or {}).items() if v.get("category") in ("malicious", "suspicious"))
    out.update(status="ok", malicious=int(stats.get("malicious", 0)), suspicious=int(stats.get("suspicious", 0)),
               harmless=int(stats.get("harmless", 0)), engines=int(sum(stats.values())), names=flagged[:12])
    return out
