"""E-mail, file and QR intake: run the analysers, store results, open incidents, record IOCs."""

from .. import config, db
from ..analysis import email_an, files, intent
from . import feeds, scanner


def _incident(title, verdict, score, desc):
    if config.AUTO_INCIDENT and verdict == "Dangerous":
        return db.create_incident(title, "Critical" if score >= 90 else "High", "تصيد", desc)
    return None


def email(raw, user="", scan_links=True, with_vt=False):
    finder = scanner._finder()
    linked = {}

    def _scan(u):
        rec = scanner.scan(u, source="email", with_vt=with_vt)
        linked[u] = (rec.get("layers") or {}).get("intent")
        return rec

    link_fn = _scan if scan_links else None
    r = email_an.analyze(raw, finder, scan_links=link_fn)
    if r["from_domain"]:
        hits = feeds.lookup("", r["from_domain"], r["from_domain"]).get("hits", [])
        if hits:
            r["evidence"].append({"type": "threat_feed", "severity": "critical", "observed_in": "threat_intel",
                                  "description": f"دومين المرسل مُدرج في مصدر التهديدات {hits[0]['source']}."})
            r["score"] = min(100, r["score"] + 50)
            r["verdict"] = "Dangerous" if r["score"] >= 60 else "Suspicious"
    bad_att = any(a.get("verdict") in ("Dangerous", "Suspicious") for a in (r.get("attachments") or []) if isinstance(a, dict))
    il = intent.analyze_message(r.get("body_preview", ""), r["headers"].get("Subject", ""), {e["type"] for e in r["evidence"]},
                                linked, exec_file=bad_att, model_p=(r.get("text_model") or {}).get("p"))
    r["intent"] = intent.assess(il, r["verdict"])
    eid = db.save_json_row("emails", {"user": user, "subject": r["headers"]["Subject"][:300],
                                      "sender": r["from_addr"][:200], "from_domain": r["from_domain"],
                                      "verdict": r["verdict"], "score": r["score"], "result": r})
    iid = _incident(f"بريد تصيد: {r['headers']['Subject'][:80] or r['from_addr']}", r["verdict"], r["score"],
                    f"فُتح تلقائيًا من تحليل البريد #{eid} (الدرجة {r['score']}).")
    if iid:
        db.execute("UPDATE emails SET incident_id=? WHERE id=?", (iid, eid))
    if r["verdict"] in ("Dangerous", "Suspicious") and r["from_domain"]:
        db.upsert_iocs([("email-domain", r["from_domain"], "")], "hyper-email")
    return eid


def file(data, filename, user="", source="upload"):
    r = files.analyze(data, filename)
    r["intent"] = _file_intent(r, data)
    fid = db.save_json_row("files", {"user": user, "source": source, "filename": r["filename"], "size": r["size"],
                                     "sha256": r["sha256"], "ftype": r["type_ar"], "verdict": r["verdict"],
                                     "score": r["score"], "result": r})
    iid = _incident(f"ملف ضار: {r['filename']}", r["verdict"], r["score"],
                    f"فُتح تلقائيًا من تحليل الملف #{fid} (الدرجة {r['score']}).")
    if iid:
        db.execute("UPDATE files SET incident_id=? WHERE id=?", (iid, fid))
    if r["verdict"] in ("Dangerous", "Suspicious"):
        db.upsert_iocs([("sha256", r["sha256"], "")], "hyper-file")
    return fid


def _file_intent(r, data):
    """Intent of a file: executable/smuggling with bad evidence -> malware delivery; HTML/script/SVG -> what the page text asks for."""
    types = {e["type"] for e in r.get("evidence", [])}
    risky = r["verdict"] in ("Dangerous", "Suspicious")
    exec_file = risky and (r.get("type") in ("pe", "elf", "apk", "jar", "lnk") or "html_smuggling" in types
                           or any(t.startswith("yara") or t == "ml_static" for t in types))
    text = ""
    if r.get("type") in ("html", "svg", "script", "rtf"):
        text = data[:200_000].decode("utf-8", "ignore")
        import re as _re
        text = _re.sub(r"<[^>]+>", " ", text)
    il = intent.analyze_message(text, r.get("filename", ""), types, None, exec_file=exec_file)
    return intent.assess(il, r["verdict"])
