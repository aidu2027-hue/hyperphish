"""Layer: page content + behaviour (static fetch, no JavaScript is executed).

The page is downloaded with plain HTTP requests, never rendered, so nothing on the
page can run on this machine. Every redirect hop is checked against private/internal
addresses (SSRF protection). The output is a list of OBSERVED facts (evidence) and a
rule-based score. The team-trained content model replaces the score in week 2.
"""

import hashlib
import ipaddress
import re
import socket
import threading
import time
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .. import config

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/124.0 Safari/537.36")
MAX_BYTES = 3 * 1024 * 1024
MAX_HOPS = 6
TIMEOUT = 12

BRANDS = {
    "paypal": "paypal.com", "apple": "apple.com", "icloud": "icloud.com", "microsoft": "microsoft.com",
    "office 365": "office.com", "outlook": "outlook.com", "onedrive": "live.com", "google": "google.com",
    "gmail": "google.com", "facebook": "facebook.com", "instagram": "instagram.com", "whatsapp": "whatsapp.com",
    "netflix": "netflix.com", "amazon": "amazon.com", "ebay": "ebay.com", "chase": "chase.com",
    "wells fargo": "wellsfargo.com", "citibank": "citi.com", "hsbc": "hsbc.com", "dhl": "dhl.com",
    "fedex": "fedex.com", "usps": "usps.com", "adobe": "adobe.com", "dropbox": "dropbox.com",
    "docusign": "docusign.com", "linkedin": "linkedin.com", "yahoo": "yahoo.com", "binance": "binance.com",
    "coinbase": "coinbase.com", "metamask": "metamask.io", "steam": "steampowered.com", "roblox": "roblox.com",
    "telegram": "telegram.org", "spotify": "spotify.com", "aramex": "aramex.com", "vodafone": "vodafone.com",
}
EXFIL_PATTERNS = {
    "api.telegram.org/bot": "يرسل البيانات إلى بوت Telegram",
    "discord.com/api/webhooks": "يرسل البيانات إلى Discord webhook",
    "discordapp.com/api/webhooks": "يرسل البيانات إلى Discord webhook",
    "formspree.io": "يرسل النموذج إلى خدمة نماذج خارجية (Formspree)",
    "submit-form.com": "يرسل النموذج إلى خدمة نماذج خارجية",
    "getform.io": "يرسل النموذج إلى خدمة نماذج خارجية (Getform)",
    "ngrok": "يتصل بخدمة أنفاق (ngrok)",
}
OBFUSCATION = [r"eval\s*\(\s*atob\s*\(", r"eval\s*\(\s*unescape\s*\(", r"document\.write\s*\(\s*unescape\s*\(",
               r"String\.fromCharCode\s*\((?:\s*\d+\s*,){20,}", r"\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){40,}"]
CARD_HINTS = ("cardnumber", "card_number", "cc-number", "ccnumber", "cvv", "cvc", "card-number", "expiry",
              "exp-date", "expdate", "cc-exp", "securitycode")
OTP_HINTS = ("otp", "one-time", "verification code", "2fa", "sms code", "pin")
LOGIN_WORDS = ("sign in", "log in", "login", "password", "verify your", "confirm your", "account suspended",
               "unusual activity", "update your payment", "تسجيل الدخول", "كلمة المرور")


class BlockedTarget(Exception):
    pass


# Exact HTTPS hosts that ARE a brand's own sign-in / account pages (never whole domains: sites.google.com, docs.google.com/forms,
# *.github.io, *.firebaseapp.com ... host other people's content). Checked on the FINAL host after redirects. In 63k labelled URLs
# (30k legit / 34k phishing) 38 legit and 0 phishing pages were served from these hosts.
OFFICIAL_IDENTITY_HOSTS = {
    # brand: {host: path prefixes that are the brand's own sign-in / account flow (None = the whole host is the sign-in service)}
    "Google": {"accounts.google.com": None, "mail.google.com": None, "myaccount.google.com": None, "accounts.youtube.com": None},
    "Microsoft": {"login.microsoftonline.com": None, "login.live.com": None, "login.microsoft.com": None, "account.microsoft.com": None,
                  "outlook.live.com": None, "outlook.office.com": None},
    "PayPal": {"www.paypal.com": ("/signin", "/authflow", "/us/signin", "/myaccount")},
    "Apple": {"appleid.apple.com": None, "idmsa.apple.com": None},
    "Facebook": {"www.facebook.com": ("/login",), "m.facebook.com": ("/login",)},
    "Instagram": {"www.instagram.com": ("/accounts/login",)},
    "LinkedIn": {"www.linkedin.com": ("/login", "/uas/login", "/checkpoint")},
    "GitHub": {"github.com": ("/login", "/session")},
    "Amazon": {"www.amazon.com": ("/ap/",), "www.amazon.eg": ("/ap/",), "www.amazon.co.uk": ("/ap/",)},
    "Dropbox": {"www.dropbox.com": ("/login",)},
    "Netflix": {"www.netflix.com": ("/login",)},
    "Yahoo": {"login.yahoo.com": None},
}


def official_identity(final_url):
    """-> brand name if the URL is HTTPS on one of the brand's own sign-in endpoints (exact host, and path prefix where the host also serves
    other content), else None. Never a registrable-domain match, so user-content hosts and look-alikes can't qualify."""
    u = urlparse(final_url or "")
    if u.scheme != "https" or (u.port not in (None, 443)) or u.username or u.password:
        return None
    h = (u.hostname or "").lower()
    path = u.path or "/"
    for brand, hosts in OFFICIAL_IDENTITY_HOSTS.items():
        if h in hosts:
            prefixes = hosts[h]
            if prefixes is None or any(path.startswith(x) for x in prefixes):
                return brand
    return None


def trust_decision(final_url, dynamic_final_url, evidence, score):
    """Brand name when the page may be treated as the official sign-in page: the static AND (if it ran) the post-JavaScript URL are the same
    official endpoint, and nothing high/critical was found in code or behaviour."""
    brand = official_identity(final_url)
    if not brand:
        return None
    if dynamic_final_url and official_identity(dynamic_final_url) != brand:
        return None
    if any(e["severity"] in ("critical", "high") for e in evidence) or score >= 30:
        return None
    return brand


def is_internal_host(host):
    """True if the host resolves to this machine or a private network."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True
    return False


BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9,ar;q=0.8",
    "Upgrade-Insecure-Requests": "1", "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "none", "Sec-Fetch-User": "?1",
}


MOBILE_HEADERS = {
    "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9",
    "Upgrade-Insecure-Requests": "1",
}
TEXT_HEADERS = {"User-Agent": "Lynx/2.9.0 libwww-FM/2.14 SSL-MM/1.4.1 OpenSSL/3.0.2", "Accept": "text/html, text/plain;q=0.9, */*;q=0.1", "Accept-Language": "en"}
# client profiles tried (honest browser/text-browser identities, no crawler impersonation, no CAPTCHA solving) when the first request is refused
PROFILES = (("browser-headers", BROWSER_HEADERS), ("mobile-browser", MOBILE_HEADERS), ("text-browser", TEXT_HEADERS))
FETCH_BUDGET = 30            # seconds for ALL attempts of one page (the serverless function limit is 60 s)
_ctx = threading.local()

WAF_HEADERS = (("cf-mitigated", "Cloudflare"), ("cf-ray", "Cloudflare"), ("x-amzn-waf-action", "AWS WAF"), ("x-sucuri-id", "Sucuri"), ("x-iinfo", "Imperva"),
               ("x-datadome", "DataDome"), ("x-px-", "PerimeterX"), ("x-akamai", "Akamai"), ("akamai-grn", "Akamai"))


def _waf(headers):
    """Name of the protection layer that answered (from response headers), or ''. Only used to explain a refusal to the person."""
    low = {k.lower(): v for k, v in (headers or {}).items()}
    for key, name in WAF_HEADERS:
        if name and any(k == key or k.startswith(key) for k in low):
            return name
    srv = (low.get("server") or "").lower()
    for token, name in (("cloudflare", "Cloudflare"), ("akamaighost", "Akamai"), ("incapsula", "Imperva"), ("awselb", "AWS"), ("sucuri", "Sucuri")):
        if token in srv:
            return name
    return ""


def _left():
    d = getattr(_ctx, "deadline", None)
    return 999 if d is None else d - time.time()


def _words(html):
    try:
        return len(re.sub(r"\s+", " ", BeautifulSoup(html or "", "html.parser").get_text(" ")).split())
    except Exception:
        return 0


def last_attempts():
    """What the most recent fetch_resilient call on this thread tried: [{'via': name, 'status': code}, ...]."""
    return list(getattr(_ctx, "attempts", []))


def _looks_blocked(code, html):
    """True when the server refused an automated client (status or a WAF / bot-check page) instead of serving the real page."""
    if code in (401, 403, 406, 429, 451, 503):
        return True
    if code == 200 and html and len(html) < 6000:
        text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html)).lower()
        return len(text) < 800 and bool(BLOCK_PAGE_RE.search(text))
    return False


def _wayback(url):
    """Closest archived copy of the page (Internet Archive), fetched as raw HTML. -> (snapshot_url, status, html, date) or None."""
    try:
        r = requests.get("https://archive.org/wayback/available", params={"url": url}, timeout=8)
        snap = (r.json().get("archived_snapshots") or {}).get("closest") or {}
        su = snap.get("url") or ""
        host = (urlparse(su).hostname or "").lower()
        if not snap.get("available") or not (host == "archive.org" or host.endswith(".archive.org")):
            return None
        ts = snap.get("timestamp") or ""
        raw = re.sub(r"/web/(\d+)/", r"/web/\1id_/", su.replace("http://", "https://", 1), count=1)
        g = requests.get(raw, headers={"User-Agent": UA}, timeout=TIMEOUT, stream=True)
        body = g.raw.read(MAX_BYTES, decode_content=True)
        if g.status_code != 200 or len(body) < 200:
            return None
        return raw, g.status_code, body.decode(g.encoding or "utf-8", errors="replace"), f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"
    except Exception:
        return None


def fetch_resilient(url):
    """Direct fetch; if the server refuses (or returns an empty JavaScript shell), retry with other client profiles (full desktop browser headers,
    a mobile browser, a text browser), then fall back to an archived copy. All attempts share one time budget.
    -> (final_url, status, html, chain, via, archive_date). via: direct | browser-headers | mobile-browser | text-browser | archive | blocked."""
    _ctx.deadline, _ctx.attempts = time.time() + FETCH_BUDGET, []
    try:
        return _fetch_resilient(url)
    finally:
        _ctx.deadline = None


def _try(url, name, headers):
    try:
        r = fetch(url, headers=headers)
    except BlockedTarget:
        raise
    except Exception:
        _ctx.attempts.append({"via": name, "status": "error"})
        return None
    _ctx.attempts.append({"via": name, "status": r[1]})
    return r


def _fetch_resilient(url):
    final, code, html, chain = fetch(url)
    _ctx.attempts.append({"via": "direct", "status": code})
    if not _looks_blocked(code, html):
        if code < 400 and html and _words(html) < 40 and len(re.findall(r"<script", html, re.I)) >= 3:      # empty JavaScript shell: another client may get readable HTML
            best = (final, code, html, chain, "direct", _words(html))
            for name, hd in PROFILES[1:]:
                if _left() < 5:
                    break
                r = _try(url, name, hd)
                if r and not _looks_blocked(r[1], r[2]) and r[1] < 400 and _words(r[2]) > max(2 * best[5], 40):
                    best = (r[0], r[1], r[2], r[3], name, _words(r[2]))
            return best[0], best[1], best[2], best[3], best[4], None
        return final, code, html, chain, "direct", None
    for name, hd in PROFILES:
        if _left() < 5:
            break
        r = _try(url, name, hd)
        if r and not _looks_blocked(r[1], r[2]):
            return r[0], r[1], r[2], r[3], name, None
    if _left() > 6:
        arc = _wayback(final or url)
        _ctx.attempts.append({"via": "archive", "status": "found" if arc else "none"})
        if arc:
            su, ac, ah, date = arc
            return final, 200, ah, chain + [{"url": su, "status": ac, "archive": True}], "archive", date
    return final, code, html, chain, "blocked", None


def fetch(url, html_only=False, headers=None):
    """Follow redirects by hand, checking every hop. -> (final_url, status, html, chain).
    html_only: do not read the body unless the server says it is HTML (used when collecting from malware feeds)."""
    chain, current = [], url
    session = requests.Session()
    for _ in range(MAX_HOPS):
        host = urlparse(current).hostname or ""
        if is_internal_host(host):
            raise BlockedTarget(f"{host} يشير إلى عنوان داخلي")
        r = session.get(current, headers=headers or {"User-Agent": UA}, timeout=max(3, min(TIMEOUT, _left())), allow_redirects=False, stream=True)
        chain.append({"url": current, "status": r.status_code})
        if r.status_code >= 400:
            waf, srv = _waf(r.headers), (r.headers.get("Server") or "")[:40]
            if waf:
                chain[-1]["waf"] = waf
            if srv:
                chain[-1]["server"] = srv
        if r.is_redirect or r.status_code in (301, 302, 303, 307, 308):
            nxt = r.headers.get("Location")
            r.close()
            if not nxt:
                break
            current = urljoin(current, nxt)
            continue
        ctype = (r.headers.get("Content-Type") or "").lower()
        if html_only and "html" not in ctype:
            r.close()
            chain[-1]["skipped"] = ctype[:60] or "no content-type"
            return current, r.status_code, "", chain
        body = r.raw.read(MAX_BYTES, decode_content=True)
        r.close()
        enc = r.encoding or "utf-8"
        return current, r.status_code, body.decode(enc, errors="replace"), chain
    return current, chain[-1]["status"] if chain else 0, "", chain


def _reg(host, find_domain):
    return find_domain(host)[0] if host else ""


class _DynamicOff(Exception):
    pass


BLOCK_PAGE_RE = re.compile(r"request has been blocked|access denied|just a moment|attention required|verify (that )?you are (a )?human|checking your browser|"
                           r"enable javascript and cookies|pardon our interruption|request blocked|unusual traffic|are you a robot|errors\.edgesuite|"
                           r"incapsula incident|sorry, you have been blocked")


def analyze(url, find_domain):
    out = {"layer": "content", "status": "ok", "facts": {}, "evidence": [], "score": 0, "verdict": "موقع آمن",
           "method": "نموذج المحتوى المدرَّب content-v1 + قواعد أدلة سلوكية"}
    try:
        if is_internal_host(urlparse(url).hostname or ""):        # first hop (every redirect is checked in fetch)
            raise BlockedTarget(f"{urlparse(url).hostname} يشير إلى عنوان داخلي")
        final_url, code, html, chain, via, archive_date = fetch_resilient(url)
    except BlockedTarget as e:
        out.update(status="skipped", verdict="تم التخطي", reason=f"لم يتم الجلب: {e} (حماية الخادم).")
        return out
    except Exception as e:
        out.update(status="unavailable", verdict="تعذّر الوصول للموقع",
                   reason=f"تعذّر تحميل الصفحة ({type(e).__name__}).")
        return out

    page_host = (urlparse(final_url).hostname or "").lower()
    start_reg = _reg((urlparse(url).hostname or "").lower(), find_domain)
    page_reg = _reg(page_host, find_domain)
    f = out["facts"]
    f.update(final_url=final_url, http_status=code, redirects=len(chain) - 1, redirect_chain=chain,
             cross_domain_redirect=bool(start_reg and page_reg and start_reg != page_reg), html_bytes=len(html))
    f.update(fetched_via=via, archive_date=archive_date, fetch_attempts=last_attempts())
    waf = next((h.get("waf") for h in reversed(chain) if isinstance(h, dict) and h.get("waf")), "")
    if waf:
        f["protection"] = waf
    if via == "blocked":
        tried = "، ".join(f"{a['via']}:{a['status']}" for a in f["fetch_attempts"])
        out.update(status="blocked", verdict="الموقع يمنع الفحص الآلي",
                   reason=f"الموقع{' (محمي بـ ' + waf + ')' if waf else ''} رفض الوصول الآلي (HTTP {code}) حتى بعد تجربة ملفات تعريف عميل متعددة ({tried}) ولا توجد نسخة مؤرشفة. "
                          "لم يُحكم على المحتوى؛ الحكم المجمّع أعلاه مبني على الرابط والنطاق وشهادة TLS وعمر النطاق والاستخبارات.")
        return out
    if code >= 400 or len(html) < 200:
        out.update(status="unavailable", verdict="تعذّر الوصول للموقع",
                   reason=f"الخادم ردّ بـ HTTP {code} وحجم {len(html)} بايت.")
        return out

    soup = BeautifulSoup(html, "html.parser")
    text = re.sub(r"\s+", " ", soup.get_text(" ")).strip()
    low = text.lower()
    raw_low = html.lower()
    title = (soup.title.string or "").strip() if soup.title and soup.title.string else ""
    f["title"] = title[:200]
    icon = soup.find("link", rel=lambda r: r and "icon" in " ".join(r).lower())
    f["favicon_url"] = urljoin(final_url, icon["href"]) if icon is not None and icon.get("href") else None
    f["page_reg"] = page_reg
    f["lang"] = (soup.html.get("lang") if soup.html else None) or ""
    f["text_chars"] = len(text)
    out["page_text"] = text[:2500]                  # for the intent model (not stored in reports)

    # ---- forms and inputs
    forms = soup.find_all("form")
    pw = soup.find_all("input", {"type": "password"})
    f["n_password"], f["n_forms"], f["n_inputs"] = len(pw), len(forms), len(soup.find_all("input"))
    f["blocked_page"] = len(text) < 800 and bool(BLOCK_PAGE_RE.search(low))      # a WAF / bot-check page, not the real site
    ext_forms, mail_forms = [], 0
    for form in forms:
        action = (form.get("action") or "").strip()
        if action.lower().startswith("mailto:"):
            mail_forms += 1
            continue
        if not action or action.startswith(("#", "javascript:")):
            continue
        ah = (urlparse(urljoin(final_url, action)).hostname or "").lower()
        if ah and _reg(ah, find_domain) != page_reg:
            ext_forms.append({"action_host": ah, "has_password": form.find("input", {"type": "password"}) is not None})
    inputs = soup.find_all("input")

    def attrs(i):
        return " ".join(str(i.get(a, "")) for a in ("name", "id", "placeholder", "autocomplete", "aria-label")).lower()

    card = sum(1 for i in inputs if any(h in attrs(i) for h in CARD_HINTS))
    otp = sum(1 for i in inputs if any(h in attrs(i) for h in OTP_HINTS))
    f.update(forms=len(forms), password_fields=len(pw), external_forms=len(ext_forms),
             external_login_forms=sum(1 for x in ext_forms if x["has_password"]), mailto_forms=mail_forms,
             card_fields=card, otp_fields=otp, inputs=len(inputs),
             email_fields=sum(1 for i in inputs if (i.get("type") or "").lower() in ("email", "tel")), external_form_hosts=sorted({x["action_host"] for x in ext_forms})[:5])

    # ---- frames, scripts, redirects in page
    iframes = soup.find_all("iframe")
    hidden_if = sum(1 for i in iframes if re.search(r"display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*[\"']?0",
                                                     str(i).lower()))
    scripts = soup.find_all("script")
    ext_scripts = sum(1 for s in scripts if s.get("src") and
                      _reg((urlparse(urljoin(final_url, s["src"])).hostname or ""), find_domain) != page_reg)
    meta_refresh = bool(soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)}))
    js_redirect = bool(re.search(r"(window|document|top)\.location(\.href)?\s*=|location\.replace\s*\(", raw_low))
    obf = [p for p in OBFUSCATION if re.search(p, html, re.I)]
    exfil = sorted({desc for pat, desc in EXFIL_PATTERNS.items() if pat in raw_low})
    f["js_shell"] = bool(len(text.split()) < 40 and len(scripts) >= 3)      # almost no readable HTML: the page is built by JavaScript
    f.update(iframes=len(iframes), hidden_iframes=hidden_if, scripts=len(scripts), external_scripts=ext_scripts,
             meta_refresh=meta_refresh, js_redirect=js_redirect, obfuscation_patterns=len(obf), exfil_endpoints=exfil)

    # ---- links
    links = soup.find_all("a")
    hrefs = [(a.get("href") or "").strip() for a in links]
    dead = sum(1 for h in hrefs if h in ("", "#", "#!") or h.lower().startswith("javascript:void"))
    ext_links = sum(1 for h in hrefs if h.startswith("http") and _reg((urlparse(h).hostname or ""), find_domain)
                    not in ("", page_reg))
    f.update(links=len(links), dead_link_ratio=round(dead / len(links), 3) if links else 0.0,
             external_link_ratio=round(ext_links / len(links), 3) if links else 0.0)

    # ---- brand shown on the page vs the real owner
    head = (title + " " + low[:3000]).lower()
    shown = sorted({b for b in BRANDS if re.search(r"(?<![a-z])" + re.escape(b) + r"(?![a-z])", head)})
    not_owner = [b for b in shown if not page_reg.endswith(BRANDS[b]) and BRANDS[b].split(".")[0] not in page_reg]
    f.update(brands_on_page=shown, brands_not_owner=not_owner,
             login_words=sum(low.count(w) for w in LOGIN_WORDS))

    # ---- fingerprint of the page structure (for campaign detection)
    tags = [t.name for t in soup.find_all(True)][:600]
    form_sig = "|".join(sorted(i.get("type", "text") + ":" + str(i.get("name", ""))[:20] for i in inputs))[:800]
    out["fingerprint"] = hashlib.sha1(("/".join(tags) + "#" + form_sig).encode()).hexdigest()[:16]

    # ---- team-trained content model (content-v1) + SHAP explanation
    try:
        from . import content_model
        if content_model.available():
            feats = content_model.features(soup, html, final_url, lambda h: _reg(h, find_domain))
            info = feats.pop("info", None) if isinstance(feats, dict) else None
            out["model"] = content_model.predict(feats)
            if info:
                f["page_info"] = info
            if content_model.stack_available() or content_model.v3_available():
                from . import page_features
                v2 = page_features.extract_static(soup, html, final_url, lambda h: _reg(h, find_domain))
                out["page_feats_v2"] = {k: v2[k] for k in page_features.FEATURES if k in v2}
                out["html_indicators"] = [{"severity": s, "text": t} for s, t in v2.get("indicators", [])]
                out["html_extra"] = {k: v2[k] for k in page_features.EXTRA_FEATURES if k in v2}
                if content_model.v3_available():            # content-v3 (old + new data) replaces content-v1's score
                    m3 = content_model.predict_v3(out["page_feats_v2"])
                    if m3:
                        if isinstance(out.get("model"), dict) and "prob_phishing" in out["model"]:
                            m3["v1_prob_phishing"] = out["model"]["prob_phishing"]
                        out["model"] = m3
    except Exception as e:  # the rule evidence still works without the model
        out["model"] = {"error": type(e).__name__}

    # ---- evidence + rule-based score
    ev, score = [], 0

    def add(kind, sev, desc, pts):
        nonlocal score
        ev.append({"type": kind, "severity": sev, "description": desc, "observed_in": "page"})
        score += pts

    if exfil:
        add("exfiltration_endpoint", "critical", "كود الصفحة " + "؛ ".join(exfil) + ".", 45)
    if f["external_login_forms"]:
        add("external_login_form", "high", "نموذج تسجيل دخول يرسل كلمة المرور إلى موقع آخر: "
            + ", ".join(f["external_form_hosts"]) + ".", 35)
    if not_owner and (f["password_fields"] or card):
        add("brand_impersonation_text", "high", "الصفحة تقدّم نفسها على أنها " + "، ".join(not_owner)
            + " وتطلب بيانات الدخول، لكن الموقع لا يتبع هذه العلامة التجارية.", 35)
    elif not_owner:
        add("brand_mention", "low", "الصفحة تذكر " + "، ".join(not_owner) + " (وهي ليست مالكة الموقع).", 5)
    if card:
        add("card_fields", "high", f"الصفحة تطلب بيانات بطاقة دفع ({card} حقل).", 20)
    if f["password_fields"]:
        add("password_field", "medium", f"الصفحة تحتوي على {f['password_fields']} حقل كلمة مرور.", 10)
    if otp:
        add("otp_fields", "medium", "الصفحة تطلب رمز تحقق لمرة واحدة (OTP).", 10)
    if mail_forms:
        add("mailto_form", "medium", "نموذج يرسل بياناته بالبريد (mailto:)، وهو أسلوب شائع في أدوات التصيد.", 15)
    if hidden_if:
        add("hidden_iframe", "medium", f"{hidden_if} إطار iframe مخفي.", 15)
    if obf:
        add("obfuscated_script", "medium", "الصفحة تحتوي على JavaScript مُموّه (obfuscated).", 15)
    if f["cross_domain_redirect"]:
        add("cross_domain_redirect", "medium", f"الرابط أعاد التوجيه إلى موقع آخر ({page_reg}).", 10)
    if meta_refresh or js_redirect:
        add("client_redirect", "low", "الصفحة تعيد توجيه المتصفح تلقائيًا (meta refresh / JavaScript).", 5)
    if links and f["dead_link_ratio"] > 0.6 and len(links) >= 5 and f["password_fields"]:
        add("dead_links", "medium", f"{int(f['dead_link_ratio'] * 100)}% من الروابط لا تؤدي لأي مكان بينما تطلب الصفحة كلمة مرور "
                                    "(صفحة دخول منسوخة).", 10)

    # ---- dynamic layer (isolated browser): what the page does when its JavaScript runs
    try:
        if not config.DYNAMIC_ENABLED:                       # off by default: the verdict rests on the static HTML analysis only
            raise _DynamicOff()
        from . import dynamic
        dyn = dynamic.run(final_url, f["password_fields"], lambda h: _reg(h, find_domain))
        html_dyn = dyn.pop("dom_html", "")
        for kind, sev, desc, pts in dyn.get("evidence", []):
            add(kind, sev, desc, pts)
        out["dynamic"] = {k: v for k, v in dyn.items() if k != "evidence"}
        if dyn.get("status") == "ok" and html_dyn and out.get("page_feats_v2"):     # score the DOM AFTER execution too; keep the higher
            from . import content_model, page_features
            sd = BeautifulSoup(html_dyn, "html.parser")
            fd = page_features.extract_static(sd, html_dyn, final_url, lambda h: _reg(h, find_domain))
            md = content_model.predict_v3({k: fd[k] for k in page_features.FEATURES if k in fd})
            if md:
                out["dynamic"]["rendered_prob_phishing"] = md["prob_phishing"]
                # The models were trained on static HTML. A rendered DOM of a JS-heavy but legitimate sign-in page (Gmail: 23 scripts) scores far
                # higher than its static HTML, so a rendered score may NOT raise the verdict probability on its own. It replaces the static
                # score only when the static HTML is an empty JavaScript shell (nothing to judge); otherwise it is shown, and the dynamic
                # BEHAVIOUR evidence (new password field, redirects, popups, hidden iframes, downloads) is what moves the verdict.
                if isinstance(out.get("model"), dict) and f.get("js_shell"):
                    out["model"]["static_prob_phishing"] = out["model"].get("prob_phishing")
                    out["model"]["prob_phishing"] = md["prob_phishing"]
                    out["model"]["scored_on"] = "rendered_dom"
                    out["page_feats_v2"] = {k: fd[k] for k in page_features.FEATURES if k in fd}
    except _DynamicOff:
        pass
    except Exception as e:
        out["dynamic"] = {"status": "error", "reason": type(e).__name__}

    # ---- the page is served from the brand's own sign-in host and nothing in it (static or dynamic) is hostile
    if via == "archive":
        add("archived_copy", "info", f"الموقع يمنع الفحص الآلي، فحُلِّلت نسخة مؤرشفة منه بتاريخ {archive_date}؛ قد تختلف عن الصفحة الحية الآن.", 0)
    elif via in ("browser-headers", "mobile-browser", "text-browser"):
        add("browser_headers_needed", "info", {"browser-headers": "الموقع رفض الطلب الآلي البسيط وقُبل بعد إرسال ترويسات متصفح كاملة.",
                                              "mobile-browser": "الطلب الأول رُفض أو رجع بصفحة فارغة؛ حُصل على الصفحة بملف تعريف متصفح جوال.",
                                              "text-browser": "الطلب الأول رُفض أو رجع بصفحة فارغة؛ حُصل على الصفحة بملف تعريف متصفح نصي."}[via], 0)
    trusted = None if via == "archive" else trust_decision(final_url, ((out.get("dynamic") or {}).get("summary") or {}).get("final_url"), ev, score)
    if trusted:
        add("official_identity_host", "info", f"الصفحة تُخدَّم من عنوان تسجيل الدخول الرسمي لـ {trusted} (HTTPS)، "
            "ولا توجد أدلة عدائية في كودها أو سلوكها.", 0)
        out["trusted_host"] = trusted

    if config.USE_BERT and text:
        try:
            from content_analyzer import ai_phishing_score
            flagged, conf = ai_phishing_score(text.lower())
            f["bert"] = {"phishing": bool(flagged), "score": round(float(conf), 3)}
            if flagged and (f["password_fields"] or card or f["external_login_forms"]):
                add("language_model", "low", f"نموذج BERT الجاهز (pre-trained) يصنّف النص كتصيد ({conf:.0%}) مع وجود حقول بيانات دخول.", 10)
        except Exception as e:
            f["bert"] = {"error": type(e).__name__}

    out["evidence"] = ev
    out["score"] = min(score, 100)
    out["verdict"] = ("موقع خطير" if score >= 60 else "موقع مشبوه" if score >= 30 else "موقع آمن")
    return out
