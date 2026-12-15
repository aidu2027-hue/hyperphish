"""E-mail (.eml) phishing analysis.

Nothing in the message is rendered or executed: headers and parts are parsed as text, attachments go to the
static file analyser (in memory), links go to the existing URL scanner (static page fetch, no JavaScript).

Authentication:
  * SPF  — evaluated here (RFC 7208 subset: ip4, ip6, a, mx, include, redirect, all; 10-lookup limit)
           for the sending IP found in the Received / Received-SPF headers.
  * DKIM — signature verified here (RFC 6376: rsa-sha256 / rsa-sha1 / ed25519-sha256, relaxed & simple
           canonicalisation) with the public key from DNS.
  * DMARC — policy from DNS + identifier alignment (relaxed / strict) of the SPF and DKIM results.
  * The receiving server's own Authentication-Results header is shown next to ours.
"""

import base64
import email
import hashlib
import ipaddress
import re
from email import policy
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from . import files, infra, lookalike

FREE_MAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com", "aol.com", "icloud.com",
             "mail.ru", "yandex.com", "proton.me", "protonmail.com", "gmx.com", "zoho.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "rb.gy", "t.ly", "s.id", "tiny.cc"}
LANG_RULES = {
    "urgency": (r"\burgent|immediately|within 24 hours|within 48 hours|as soon as possible|final notice|act now|"
                r"عاجل|فورًا|فوراً|خلال 24 ساعة|آخر فرصة|في أسرع وقت", "لغة استعجال"),
    "threat": (r"suspend|suspension|locked|disabled|terminated|unusual (sign-in|activity)|security alert|"
               r"تعليق|إيقاف|تم قفل|نشاط غير معتاد|سيتم إغلاق", "تهديد بإيقاف الحساب"),
    "credential": (r"verify your (account|identity)|confirm your (password|account|identity)|update your (account|"
                   r"payment|billing)|log ?in to (confirm|verify)|reset your password|"
                   r"تأكيد (حسابك|هويتك|بياناتك)|تحديث بياناتك|أدخل كلمة المرور|تسجيل الدخول للتحقق", "طلب بيانات دخول"),
    "money": (r"invoice|payment (failed|declined)|refund|wire transfer|bank details|gift card|"
              r"فاتورة|استرداد|تحويل بنكي|بطاقة هدايا|فشل الدفع", "طلب مالي / فاتورة"),
    "reward": (r"you have won|congratulations|prize|lottery|claim your|ربحت|مبروك|جائزة|استلم", "وعد بجائزة"),
    "delivery": (r"parcel|package|shipment|delivery (failed|attempt)|customs fee|طرد|شحنة|رسوم جمركية|التوصيل", "شحن وطرود"),
}
DNS_LIMIT = 10


# ---------------------------------------------------------------- helpers
def _txt(name):
    try:
        return [re.sub(r'"\s*"', "", t).strip('"') for t in infra._doh(name, "TXT")]
    except Exception:
        return []


def _dns(name, rtype):
    try:
        return infra._doh(name, rtype)
    except Exception:
        return []


def _domain(addr):
    return (addr.rsplit("@", 1)[-1] if "@" in addr else "").lower().strip(" <>.")


def _org(domain, finder):
    try:
        return (finder(domain)[0] or domain).lower()
    except Exception:
        return domain


def _public_ip(s):
    try:
        ip = ipaddress.ip_address(s)
        return None if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved) else str(ip)
    except ValueError:
        return None


# ---------------------------------------------------------------- SPF
def spf_eval(ip, domain, depth=0, counter=None):
    counter = counter if counter is not None else [0]
    if depth > 10 or counter[0] > DNS_LIMIT:
        return "permerror", "تجاوز حد الاستعلامات (10)"
    recs = [t for t in _txt(domain) if t.lower().startswith("v=spf1")]
    if not recs:
        return "none", f"لا يوجد سجل SPF للدومين {domain}"
    if len(recs) > 1:
        return "permerror", "أكثر من سجل SPF"
    addr = ipaddress.ip_address(ip)
    redirect = None
    for term in recs[0].split()[1:]:
        if term.startswith("redirect="):
            redirect = term.split("=", 1)[1]
            continue
        if "=" in term:
            continue
        q = term[0] if term[0] in "+-~?" else "+"
        mech = term[1:] if term[0] in "+-~?" else term
        name, _, arg = mech.partition(":")
        name = name.lower()
        cidr = None
        if "/" in name:
            name, cidr = name.split("/", 1)
        match = False
        if name == "all":
            match = True
        elif name in ("ip4", "ip6"):
            try:
                match = addr in ipaddress.ip_network(arg, strict=False)
            except ValueError:
                pass
        elif name in ("a", "mx"):
            counter[0] += 1
            target = (arg.split("/")[0] if arg else domain)
            hosts = [target] if name == "a" else [m.split()[-1] for m in _dns(target, "MX")]
            for h in hosts[:10]:
                for a in _dns(h, "A" if addr.version == 4 else "AAAA"):
                    try:
                        net = ipaddress.ip_network(f"{a}/{cidr}" if cidr else a, strict=False)
                        if addr in net:
                            match = True
                    except ValueError:
                        pass
        elif name == "include":
            counter[0] += 1
            r, _ = spf_eval(ip, arg, depth + 1, counter)
            match = r == "pass"
        elif name in ("exists", "ptr"):
            counter[0] += 1
            continue
        if match:
            res = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}[q]
            return res, f"{term} في سجل {domain}"
    if redirect:
        counter[0] += 1
        return spf_eval(ip, redirect, depth + 1, counter)
    return "neutral", "لا تطابق في سجل SPF"


# ---------------------------------------------------------------- DKIM
def _split_raw(raw):
    raw = raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    i = raw.find(b"\r\n\r\n")
    head, body = (raw[:i + 2], raw[i + 4:]) if i >= 0 else (raw, b"")
    headers, cur = [], b""
    for line in head.split(b"\r\n"):
        if line[:1] in (b" ", b"\t") and cur:
            cur += b"\r\n" + line
        else:
            if cur:
                headers.append(cur)
            cur = line
    if cur:
        headers.append(cur)
    return [(h.split(b":", 1)[0], h + b"\r\n") for h in headers if b":" in h], body


def _canon_header(raw_h, relaxed):
    if not relaxed:
        return raw_h
    name, val = raw_h.split(b":", 1)
    val = re.sub(rb"\r\n", b"", val)
    val = re.sub(rb"[ \t]+", b" ", val).strip()
    return name.strip().lower() + b":" + val + b"\r\n"


def _canon_body(body, relaxed):
    if relaxed:
        lines = [re.sub(rb"[ \t]+", b" ", l).rstrip(b" \t") for l in body.split(b"\r\n")]
        body = b"\r\n".join(lines)
    body = body.rstrip(b"\r\n")
    return body + b"\r\n" if body or not relaxed else b""


def dkim_verify(raw):
    headers, body = _split_raw(raw)
    sigs = [h for n, h in headers if n.strip().lower() == b"dkim-signature"]
    if not sigs:
        return [{"result": "none", "note": "الرسالة غير موقّعة بـ DKIM"}]
    results = []
    for sig_raw in sigs[:3]:
        val = sig_raw.split(b":", 1)[1].decode("latin-1")
        tags = {k.strip(): re.sub(r"\s+", "", v) for k, v in
                (t.split("=", 1) for t in val.split(";") if "=" in t)}
        d, s, a = tags.get("d", "").lower(), tags.get("s", ""), tags.get("a", "rsa-sha256")
        r = {"domain": d, "selector": s, "algorithm": a}
        try:
            c = tags.get("c", "simple/simple").split("/")
            hrel, brel = c[0] == "relaxed", (len(c) > 1 and c[1] == "relaxed")
            hfn = hashlib.sha1 if a == "rsa-sha1" else hashlib.sha256
            b_ = _canon_body(body, brel)
            if "l" in tags:
                b_ = b_[:int(tags["l"])]
            if base64.b64encode(hfn(b_).digest()).decode() != tags.get("bh"):
                r.update(result="fail", note="بصمة نص الرسالة (bh) لا تطابق — النص تغيّر بعد التوقيع "
                                             "(أو تغيّر عند حفظ الملف)")
                results.append(r)
                continue
            data, used = b"", {}
            for hn in [x.strip().lower() for x in tags.get("h", "").split(":") if x.strip()]:
                cands = [h for n, h in headers if n.strip().lower().decode("latin-1") == hn]
                k = used.get(hn, 0)
                if k < len(cands):
                    data += _canon_header(cands[-1 - k], hrel)
                    used[hn] = k + 1
            sig_wo_b = re.sub(rb"(\bb=)[^;]*", rb"\1", sig_raw)
            data += _canon_header(sig_wo_b, hrel).rstrip(b"\r\n")
            keyrec = " ".join(_txt(f"{s}._domainkey.{d}"))
            kt = {k.strip(): v.strip() for k, v in (t.split("=", 1) for t in keyrec.split(";") if "=" in t)}
            if not kt.get("p"):
                r.update(result="permerror", note="لم يُعثر على المفتاح العام في DNS")
                results.append(r)
                continue
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ed25519, padding
            sig = base64.b64decode(tags.get("b", ""))
            keyb = base64.b64decode(kt["p"])
            try:
                if a == "ed25519-sha256":
                    ed25519.Ed25519PublicKey.from_public_bytes(keyb).verify(sig, hashlib.sha256(data).digest())
                else:
                    try:
                        pub = serialization.load_der_public_key(keyb)
                    except ValueError:
                        pub = serialization.load_der_public_key(b"0\x82" + len(keyb).to_bytes(2, "big") + keyb)
                    pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA1() if a == "rsa-sha1" else hashes.SHA256())
                r.update(result="pass", note="التوقيع صحيح")
            except InvalidSignature:
                r.update(result="fail", note="التوقيع غير صحيح")
        except Exception as e:
            r.update(result="permerror", note=f"تعذّر التحقق ({type(e).__name__})")
        results.append(r)
    return results


# ---------------------------------------------------------------- DMARC
def dmarc(from_domain, finder):
    org = _org(from_domain, finder)
    for name in (from_domain, org):
        rec = next((t for t in _txt(f"_dmarc.{name}") if t.lower().startswith("v=dmarc1")), None)
        if rec:
            tags = {k.strip().lower(): v.strip() for k, v in (t.split("=", 1) for t in rec.split(";") if "=" in t)}
            return {"record": rec, "policy": tags.get("p", "none"), "adkim": tags.get("adkim", "r"),
                    "aspf": tags.get("aspf", "r"), "found_at": name}
    return {"record": None, "policy": None}


def _aligned(a, b, mode, finder):
    if not a or not b:
        return False
    return a == b if mode == "s" else _org(a, finder) == _org(b, finder)


# ---------------------------------------------------------------- body / links
def _parts(msg):
    text, html, atts = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        fn = part.get_filename()
        ctype = part.get_content_type()
        disp = (part.get("Content-Disposition") or "").lower()
        if fn or "attachment" in disp:
            atts.append((fn or "attachment.bin", part.get_payload(decode=True) or b"", ctype))
        elif ctype.startswith("image/") and (part.get("Content-ID") or "inline" in disp):
            # inline picture (cid:) — the usual carrier of a QR code in "quishing" mails
            atts.append((f"inline-image-{len(atts) + 1}.{ctype.split('/')[-1][:4]}", part.get_payload(decode=True) or b"", ctype))
        elif ctype == "text/plain":
            text.append(part.get_content() if hasattr(part, "get_content") else str(part.get_payload()))
        elif ctype == "text/html":
            html.append(part.get_content() if hasattr(part, "get_content") else str(part.get_payload()))
    return "\n".join(text), "\n".join(html), atts


def _links(text, html):
    out, mism = [], []
    if html:
        soup = BeautifulSoup(html, "html.parser")
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if not href.lower().startswith(("http://", "https://")):
                continue
            out.append(href)
            shown = a.get_text(" ", strip=True)
            m = re.search(r"((?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,})", shown.lower())
            if m:
                sh = urlparse(m.group(1) if "://" in m.group(1) else "http://" + m.group(1)).hostname or ""
                hh = (urlparse(href).hostname or "").lower()
                if sh and hh and not (hh == sh or hh.endswith("." + sh) or sh.endswith("." + hh)):
                    mism.append({"shown": shown[:120], "real": hh})
        for img in soup.find_all(["img", "form"]):
            src = img.get("src") or img.get("action") or ""
            if src.lower().startswith("http") and img.name == "form":
                out.append(src)
    out += re.findall(r"https?://[^\s<>\"')\]]+", text or "")
    seen, uniq = set(), []
    for u in out:
        u = u.rstrip(".,;")
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return uniq[:50], mism


# ---------------------------------------------------------------- main
def analyze(raw, finder, scan_links=None, max_links=5):
    """raw: bytes of the .eml file. finder: registered-domain finder. scan_links(url)->scan record (optional)."""
    msg = email.message_from_bytes(raw, policy=policy.default)
    ev = []

    def add(t, sev, desc, pts, where="email"):
        ev.append({"type": t, "severity": sev, "description": desc, "observed_in": where, "points": pts})

    h = {k: str(msg.get(k, "") or "") for k in ("From", "To", "Subject", "Date", "Reply-To", "Return-Path",
                                                 "Message-ID", "X-Mailer", "Authentication-Results", "Received-SPF")}
    disp, from_addr = parseaddr(h["From"])
    from_dom = _domain(from_addr)
    reply_dom = _domain(parseaddr(h["Reply-To"])[1]) if h["Reply-To"] else ""
    rp_dom = _domain(parseaddr(h["Return-Path"])[1]) if h["Return-Path"] else ""
    received = [str(x) for x in (msg.get_all("Received") or [])]

    # sending IP: Received-SPF client-ip, else first public [ip] in a "from" clause
    ip = None
    m = re.search(r"client-ip=([0-9a-fA-F:.]+)", h["Received-SPF"])
    if m:
        ip = _public_ip(m.group(1))
    if not ip:
        for r in received:
            for cand in re.findall(r"from\s.*?[\[(]((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{6,})[\])]", r, re.S):
                ip = _public_ip(cand)
                if ip:
                    break
            if ip:
                break

    # --- SPF / DKIM / DMARC
    spf_domain = rp_dom or from_dom
    spf = {"domain": spf_domain, "ip": ip}
    if ip and spf_domain:
        spf["result"], spf["reason"] = spf_eval(ip, spf_domain)
    else:
        spf["result"], spf["reason"] = "none", "لم يُعثر على عنوان IP للمرسل في الترويسات"
    dk = dkim_verify(raw)
    dm = dmarc(from_dom, finder) if from_dom else {"record": None, "policy": None}
    spf_al = spf["result"] == "pass" and _aligned(spf_domain, from_dom, dm.get("aspf", "r"), finder)
    dkim_al = any(d.get("result") == "pass" and _aligned(d.get("domain"), from_dom, dm.get("adkim", "r"), finder)
                  for d in dk)
    if not dm.get("record"):
        dm["result"] = "none"
    elif spf_al or dkim_al:
        dm["result"] = "pass"
    elif not (ip and spf_domain) and all(d.get("result") == "none" for d in dk):
        # No sender IP (SPF can't be evaluated) and no DKIM signature in a bare .eml: DMARC cannot be judged, which is not a failure.
        dm["result"] = "unverifiable"
    else:
        dm["result"] = "fail"
    auth = {"spf": spf, "dkim": dk, "dmarc": dm, "spf_aligned": spf_al, "dkim_aligned": dkim_al,
            "server_says": h["Authentication-Results"][:600]}

    if dm["result"] == "fail":
        add("dmarc_fail", "high" if dm["policy"] in ("reject", "quarantine") else "medium",
            f"فشل DMARC: لا SPF ولا DKIM متوافقان مع دومين المرسل {from_dom} (السياسة: {dm['policy']}).",
            30 if dm["policy"] in ("reject", "quarantine") else 18)
    elif dm["result"] == "unverifiable":
        add("dmarc_unverifiable", "low", f"تعذّر تقييم DMARC لدومين {from_dom}: لا عنوان IP للمرسل ولا توقيع DKIM في الملف. هذا لا يُعدّ فشلًا، لكنه لا يؤكد سلامة الرسالة.", 5)
    elif dm["result"] == "none" and from_dom:
        add("no_dmarc", "low", f"الدومين {from_dom} لا ينشر سياسة DMARC، فيسهل انتحاله.", 5)
    if spf["result"] in ("fail", "softfail"):
        add("spf_fail", "high" if spf["result"] == "fail" else "medium",
            f"SPF = {spf['result']}: الخادم {ip} غير مصرّح له بالإرسال باسم {spf_domain}.",
            20 if spf["result"] == "fail" else 10)
    if any(d.get("result") == "fail" for d in dk):
        add("dkim_fail", "medium", "توقيع DKIM غير صالح: " + next(d["note"] for d in dk if d.get("result") == "fail"), 12)

    # --- header anomalies / spoofing
    brand_disp = [b for b in lookalike.BRANDS if len(b) >= 4 and b in (disp or "").lower().replace(" ", "")]
    if brand_disp and from_dom and not any(b in from_dom for b in brand_disp):
        add("display_name_spoof", "high", f"اسم المرسل الظاهر «{disp}» يدّعي أنه {brand_disp[0]} لكن العنوان من {from_dom}.", 30)
    if from_dom in FREE_MAIL and (brand_disp or re.search(r"support|security|admin|bank|service|billing|دعم|بنك", (disp or "").lower())):
        add("freemail_brand", "medium", f"رسالة رسمية الطابع مرسلة من بريد مجاني ({from_dom}).", 15)
    if reply_dom and from_dom and _org(reply_dom, finder) != _org(from_dom, finder):
        add("reply_to_mismatch", "medium", f"الرد يذهب إلى دومين مختلف ({reply_dom}) عن المرسل ({from_dom}).", 15)
    if rp_dom and from_dom and _org(rp_dom, finder) != _org(from_dom, finder):
        add("return_path_mismatch", "low", f"عنوان الارتداد (Return-Path) من دومين مختلف: {rp_dom}.", 5)
    msgid_dom = _domain(h["Message-ID"].strip("<>"))
    if not h["Message-ID"]:
        add("no_message_id", "low", "الرسالة بلا Message-ID.", 5)
    look = lookalike.analyze(_org(from_dom, finder)) if from_dom else {"evidence": []}
    for e in look["evidence"]:
        add("sender_lookalike", e["severity"], "دومين المرسل: " + e["description"], 25 if e["severity"] == "high" else 10)
    try:
        dt = parsedate_to_datetime(h["Date"]) if h["Date"] else None
    except (TypeError, ValueError):
        dt = None
    if not h["Date"]:
        add("no_date", "low", "الرسالة بلا تاريخ.", 3)

    # --- sender reputation (domain age + feeds are added by the service layer)
    rep = {"domain": from_dom, "free_mail": from_dom in FREE_MAIL}
    if from_dom and from_dom not in FREE_MAIL:
        try:
            w = infra.rdap_domain(_org(from_dom, finder))
            rep["age_days"], rep["registrar"] = w.get("age_days"), w.get("registrar")
            if w.get("age_days") is not None and w["age_days"] < 30:
                add("young_sender_domain", "high", f"دومين المرسل مسجّل منذ {w['age_days']} يوم فقط.", 25)
            elif w.get("age_days") is not None and w["age_days"] < 180:
                add("young_sender_domain", "low", f"دومين المرسل حديث ({w['age_days']} يوم).", 5)
        except Exception:
            pass

    # --- body
    text, html, atts = _parts(msg)
    plain = text or (BeautifulSoup(html, "html.parser").get_text(" ") if html else "")
    full = (h["Subject"] + "\n" + plain).lower()
    lang = {k: desc for k, (pat, desc) in LANG_RULES.items() if re.search(pat, full)}
    if len(lang) >= 2:
        add("phishing_language", "medium" if len(lang) == 2 else "high",
            "أساليب لغوية شائعة في التصيد: " + "، ".join(lang.values()) + ".", 10 * len(lang))
    # team-trained text model (ml/train_email.py, email-v1): one explainable signal, never a verdict on its own
    tm = None
    try:
        from . import email_model
        tm = email_model.score(h["Subject"] + "\n" + plain)
    except Exception:
        tm = None
    if tm and tm["p"] >= 0.9:
        hi = tm["p"] >= 0.97
        add("text_model", "high" if hi else "medium",
            f"نموذج النص المدرَّب يرى أسلوب الرسالة قريبًا من رسائل التصيد/السبام (احتمال {tm['p']:.0%}). "
            f"أكثر الكلمات تأثيرًا: {', '.join(tm['terms'][:5])}.", 20 if hi else 12)
    links, mism = _links(text, html)
    for mm in mism[:3]:
        add("link_text_mismatch", "high", f"نص الرابط يعرض «{mm['shown']}» لكنه يذهب فعليًا إلى {mm['real']}.", 25)
    short = [u for u in links if (urlparse(u).hostname or "").lower() in SHORTENERS]
    if short:
        add("url_shortener", "medium", f"روابط مختصرة تخفي الوجهة الحقيقية ({len(short)}).", 10)
    if html and re.search(r"<form", html, re.I):
        add("html_form_in_mail", "high", "الرسالة نفسها تحتوي على نموذج إدخال بيانات.", 20)

    # --- attachments
    att_out, qr_urls = [], []
    for fn, data, ctype in atts[:10]:
        r = files.analyze(data, fn)
        q = (r.get("details") or {}).get("qr") or {}
        att_out.append({"filename": r["filename"], "size": r["size"], "type": r["type_ar"], "sha256": r["sha256"],
                        "verdict": r["verdict"], "score": r["score"], "qr_urls": q.get("urls", []),
                        "evidence": [e["description"] for e in r["evidence"]][:6]})
        qr_urls += [u for u in q.get("urls", []) if u not in qr_urls]
        if r["verdict"] in ("Dangerous", "Suspicious"):
            add("bad_attachment", "high" if r["verdict"] == "Dangerous" else "medium",
                f"المرفق «{r['filename']}»: " + (r["evidence"][0]["description"] if r["evidence"] else r["verdict"]),
                35 if r["verdict"] == "Dangerous" else 15, "file")

    if qr_urls:
        # the link is hidden inside a picture, so mail filters that read text never see it: scan it first
        links = qr_urls + [u for u in links if u not in qr_urls]
        add("qr_in_email", "medium", f"الرسالة تحتوي صورة برمز QR يقود إلى {len(qr_urls)} رابط (تقنية Quishing لإخفاء الرابط عن فلاتر النص): "
            + "، ".join(qr_urls[:2]), 12, "url")

    # --- links -> URL engine
    link_results = []
    if scan_links:
        for u in links[:max_links]:
            try:
                s = scan_links(u)
                link_results.append({"url": u, "scan_id": s["id"], "verdict": s["verdict"], "score": s["score"]})
            except ValueError:
                continue
        worst = max((l["score"] for l in link_results), default=0)
        bad = [l for l in link_results if l["verdict"] in ("Dangerous", "Suspicious")]
        if bad:
            add("malicious_link", "critical" if any(l["verdict"] == "Dangerous" for l in bad) else "medium",
                f"{len(bad)} رابط داخل الرسالة صنّفه محرك الروابط كخطر (أعلى درجة {worst}).",
                45 if any(l["verdict"] == "Dangerous" for l in bad) else 20, "url")

    # ---- unified multi-layer decision (hyper/analysis/engine.py)
    from . import engine
    GROUP = {"dmarc_fail": "auth", "dmarc_unverifiable": "auth", "no_dmarc": "auth", "spf_fail": "auth", "dkim_fail": "auth",
             "phishing_language": "text", "text_model": "text", "bad_attachment": "file", "malicious_link": "link",
             "link_text_mismatch": "link", "qr_in_email": "link", "url_shortener": "link", "html_form_in_mail": "link"}
    ops = [{"layer": e["type"], "group": GROUP.get(e["type"], "sender"), "state": "bad" if e["points"] >= 10 else "warn",
            "points": e["points"], "note": e["description"]} for e in ev]
    if (dm or {}).get("result") == "pass" or ((spf or {}).get("result") == "pass" and any(d.get("result") == "pass" for d in dk)):
        ops.append({"layer": "authentication", "group": "auth", "state": "good", "note": "DMARC/SPF+DKIM passed"})
    else:
        ops.append({"layer": "authentication", "group": "auth", "state": "none", "note": "no passing authentication result"})
    if link_results:
        clean = not [l for l in link_results if l["verdict"] in ("Dangerous", "Suspicious")]
        ops.append({"layer": "links", "group": "link", "state": "good" if clean else "none", "note": f"{len(link_results)} link(s) scanned"})
    if att_out:
        ops.append({"layer": "attachments", "group": "file", "state": "good" if all(a["verdict"] == "Safe" for a in att_out) else "none",
                    "note": f"{len(att_out)} attachment(s) analysed"})
    if tm and tm["p"] < 0.5:
        ops.append({"layer": "text_model", "group": "text", "state": "good", "note": f"text model p={tm['p']:.2f}"})
    fused = engine.fuse(ops, danger_at=60, suspicious_at=30)
    score, verdict = fused["score"], fused["verdict"]
    return {
        "headers": {k: v[:500] for k, v in h.items()}, "display_name": disp, "from_addr": from_addr,
        "from_domain": from_dom, "reply_to_domain": reply_dom, "return_path_domain": rp_dom,
        "message_id_domain": msgid_dom, "date": dt.isoformat() if dt else None, "sending_ip": ip,
        "received_hops": len(received), "auth": auth, "reputation": rep, "language": lang,
        "text_model": ({"p": round(tm["p"], 4), "terms": tm["terms"]} if tm else None), "links": links, "link_results": link_results, "link_mismatch": mism, "attachments": att_out,
        "body_preview": re.sub(r"\s+", " ", plain)[:1200],
        "evidence": [{k: v for k, v in e.items() if k != "points"} for e in ev],
        "score": score, "verdict": verdict, "confidence": fused["confidence"], "engine": fused,
        "method": "تحليل ترويسات + SPF/DKIM/DMARC + قواعد لغوية + نموذج نص مدرَّب + محرك الروابط + تحليل المرفقات الساكن",
    }
