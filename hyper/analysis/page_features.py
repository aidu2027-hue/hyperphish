"""Page features v2 — ONE extractor for training-data collection (ml/collect_pages.py) and for the live site.

Why v2: content-v1 was trained on PhiUSIIL features that a different program measured, and its legit pages were
almost all home pages. It learned "login page = phishing" (our own /login page scored 89 %). v2 measures pages with
this file only (no train/serve skew) and adds features that separate a REAL login page from a FAKE one:
where the form sends the password, whether the page links/loads assets from a brand it is not, obfuscation, etc.
Needs only BeautifulSoup (no browser, no JavaScript is executed).
"""

import math
import re
from collections import Counter
from urllib.parse import urljoin, urlparse

# brand -> official registered domains (a page that shows the brand but lives elsewhere is suspicious)
BRANDS = {
    "paypal": ["paypal.com", "paypal.me", "paypalobjects.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com", "office365.com",
                  "sharepoint.com", "onedrive.com", "msauth.net", "msftauth.net", "azure.com", "windows.net", "bing.com"],
    "office 365": ["office.com", "microsoftonline.com", "office365.com", "microsoft.com"],
    "outlook": ["outlook.com", "live.com", "office.com", "microsoft.com"],
    "onedrive": ["onedrive.com", "live.com", "microsoft.com"],
    "sharepoint": ["sharepoint.com", "microsoft.com"],
    "apple": ["apple.com", "icloud.com", "mzstatic.com"], "icloud": ["icloud.com", "apple.com"],
    "google": ["google.com", "gstatic.com", "googleapis.com", "youtube.com", "gmail.com", "googleusercontent.com"],
    "gmail": ["gmail.com", "google.com"],
    "facebook": ["facebook.com", "fb.com", "fbcdn.net", "meta.com", "messenger.com"],
    "instagram": ["instagram.com", "cdninstagram.com", "facebook.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net", "facebook.com"],
    "netflix": ["netflix.com", "nflxext.com", "nflximg.net"], "amazon": ["amazon.com", "amazon.co.uk", "amazon.de",
                                                                       "amazon.eg", "amazon.sa", "media-amazon.com",
                                                                       "amazonaws.com", "aws.amazon.com"],
    "ebay": ["ebay.com", "ebaystatic.com"], "dhl": ["dhl.com", "dhl.de"], "fedex": ["fedex.com"],
    "usps": ["usps.com"], "adobe": ["adobe.com", "adobelogin.com"], "dropbox": ["dropbox.com", "dropboxstatic.com"],
    "docusign": ["docusign.com", "docusign.net"], "linkedin": ["linkedin.com", "licdn.com"],
    "yahoo": ["yahoo.com", "yimg.com"], "binance": ["binance.com"], "coinbase": ["coinbase.com"],
    "metamask": ["metamask.io"], "steam": ["steampowered.com", "steamcommunity.com", "steamstatic.com"],
    "roblox": ["roblox.com", "rbxcdn.com"], "telegram": ["telegram.org", "t.me"],
    "chase": ["chase.com"], "wells fargo": ["wellsfargo.com"], "bank of america": ["bankofamerica.com"],
    "citibank": ["citi.com", "citibank.com"], "hsbc": ["hsbc.com", "hsbc.co.uk"], "aol": ["aol.com"],
    "att": ["att.com"], "verizon": ["verizon.com"], "x.com": ["x.com", "twitter.com", "twimg.com"],
    "twitter": ["twitter.com", "x.com", "twimg.com"], "tiktok": ["tiktok.com"], "spotify": ["spotify.com", "scdn.co"],
    "discord": ["discord.com", "discordapp.com", "discord.gg"], "github": ["github.com", "githubassets.com"],
    "zoom": ["zoom.us"], "wetransfer": ["wetransfer.com"], "vodafone": ["vodafone.com", "vodafone.com.eg"],
    "orange": ["orange.com", "orange.eg"], "etisalat": ["etisalat.ae", "etisalat.eg"], "stc": ["stc.com.sa"],
    "fawry": ["fawry.com"], "instapay": ["instapay.eg"], "banque misr": ["banquemisr.com"],
    "national bank of egypt": ["nbe.com.eg"], "cib": ["cibeg.com"], "trust wallet": ["trustwallet.com"],
    "ledger": ["ledger.com"], "kucoin": ["kucoin.com"], "okx": ["okx.com"], "bybit": ["bybit.com"],
    "booking.com": ["booking.com"], "airbnb": ["airbnb.com"], "royal mail": ["royalmail.com"],
    "aramex": ["aramex.com"], "outlook web app": ["outlook.com", "office.com", "microsoft.com"],
    "webmail": [], "roundcube": [], "cpanel": ["cpanel.net"],
}
_BRAND_RE = re.compile(r"\b(" + "|".join(re.escape(b) for b in sorted(BRANDS, key=len, reverse=True)) + r")\b")
CRED_WORDS = re.compile(r"\b(sign in|log in|login|signin|password|passcode|verify|verification|account|"
                        r"suspended|unlock|confirm|wallet|seed phrase|recovery phrase|private key|ssn|"
                        r"card number|cvv|expir|billing|update your|تسجيل الدخول|كلمة المرور|كلمة السر|حسابك|"
                        r"تحقق|تأكيد|بطاقة)\b", re.I)
URGENCY = re.compile(r"\b(urgent|immediately|within 24 hours|within 48 hours|suspend|locked|unusual activity|"
                     r"limited|expire|final notice|فورًا|خلال 24 ساعة|إيقاف|تعليق)\b", re.I)

FEATURES = [
    "has_title", "title_len", "has_favicon", "favicon_external", "has_description", "has_viewport", "has_lang",
    "html_kb_log", "text_words_log", "n_forms", "n_inputs", "n_password", "n_hidden", "n_email_inputs",
    "form_external", "form_action_empty", "form_action_php", "form_action_mailto", "form_get_password",
    "n_links_log", "link_empty_ratio", "link_external_ratio", "link_top_ext_share", "link_top_ext_is_brand",
    "n_scripts", "script_external_ratio", "inline_script_kb_log", "n_css", "n_img", "img_external_ratio",
    "img_data_uri", "n_iframe", "iframe_external", "obfuscation", "js_redirect", "meta_refresh",
    "disable_rightclick", "brand_title_mismatch", "brand_text_mismatch", "brand_mentions", "cred_words",
    "urgency_words", "has_copyright", "copyright_year", "has_social", "has_privacy_link", "has_nav",
    "n_internal_links_log", "has_captcha", "autocomplete_off", "telegram_or_discord_api",
]
SOCIAL = ("facebook.com/", "twitter.com/", "x.com/", "instagram.com/", "linkedin.com/", "youtube.com/",
          "tiktok.com/", "github.com/")


def _log(x):
    return round(math.log1p(max(x, 0)), 4)


def brand_owner_ok(brand, page_reg):
    owned = BRANDS.get(brand, [])
    return any(page_reg == d or page_reg.endswith("." + d) for d in owned)


def _brand_mismatch(text, page_reg):
    hits = [b for b in set(_BRAND_RE.findall(text.lower())) if BRANDS.get(b)]
    return [b for b in hits if not brand_owner_ok(b, page_reg)]


def extract(soup, html, page_url, reg_of):
    """-> dict of FEATURES + 'info' (human-readable details used for explanations). reg_of(host) -> reg domain."""
    low = html.lower()
    page_reg = reg_of((urlparse(page_url).hostname or "").lower())
    text = re.sub(r"\s+", " ", soup.get_text(" ")).strip()
    tlow = text.lower()
    title = (soup.title.string or "").strip() if soup.title and soup.title.string else ""

    def ext(u):
        try:
            h = (urlparse(urljoin(page_url, u)).hostname or "").lower()
        except ValueError:
            return None
        if not h:
            return None
        r = reg_of(h)
        return None if r == page_reg else r

    fav = soup.find("link", rel=lambda r: r and "icon" in " ".join(r).lower())
    fav_ext = 1 if fav is not None and fav.get("href") and ext(fav["href"]) else 0

    forms = soup.find_all("form")
    inputs = soup.find_all("input")
    types = [(i.get("type") or "text").lower() for i in inputs]
    f_ext = f_empty = f_php = f_mail = f_get_pw = 0
    for fm in forms:
        a = (fm.get("action") or "").strip()
        has_pw = fm.find("input", {"type": "password"}) is not None
        if not a or a.startswith(("#", "javascript:")):
            f_empty += 1
        elif a.lower().startswith("mailto:"):
            f_mail += 1
        else:
            if ext(a):
                f_ext += 1
            if re.search(r"\.php(\?|$)", a.lower()):
                f_php += 1
        if has_pw and (fm.get("method") or "get").lower() == "get" and a and not a.startswith("#"):
            f_get_pw += 1

    links = [(a.get("href") or "").strip() for a in soup.find_all("a")]
    n_links = len(links)
    empty = sum(1 for h in links if not h or h == "#" or h.lower().startswith("javascript:"))
    ext_regs = [r for r in (ext(h) for h in links if h and not h.startswith(("#", "mailto:", "tel:", "javascript:")))
                if r]
    top_ext, top_n = (Counter(ext_regs).most_common(1)[0] if ext_regs else (None, 0))
    top_is_brand = int(bool(top_ext) and any(top_ext == d for ds in BRANDS.values() for d in ds))
    internal = n_links - empty - len(ext_regs)

    scripts = soup.find_all("script")
    src_scripts = [s.get("src") for s in scripts if s.get("src")]
    inline = "".join(s.string or "" for s in scripts if not s.get("src"))
    imgs = [i.get("src") or "" for i in soup.find_all("img")]
    iframes = [f.get("src") or "" for f in soup.find_all("iframe")]
    obf = sum(low.count(k) for k in ("atob(", "unescape(", "eval(", "fromcharcode", "document.write(",
                                     "\\x", "escape("))
    cy = re.search(r"(?:©|&copy;|copyright)\s*(?:\d{4}\s*[-–]\s*)?(20\d\d)", tlow + " " + low[:200000])
    title_mis = _brand_mismatch(title, page_reg)
    text_mis = _brand_mismatch(tlow[:20000], page_reg)
    hrefs_low = " ".join(h.lower() for h in links)

    f = {
        "has_title": int(bool(title)), "title_len": min(len(title), 200),
        "has_favicon": int(fav is not None), "favicon_external": fav_ext,
        "has_description": int(bool(soup.find("meta", attrs={"name": re.compile("^description$", re.I)}))),
        "has_viewport": int(bool(soup.find("meta", attrs={"name": re.compile("^viewport$", re.I)}))),
        "has_lang": int(bool(soup.html and soup.html.get("lang"))),
        "html_kb_log": _log(len(html) / 1024), "text_words_log": _log(len(text.split())),
        "n_forms": len(forms), "n_inputs": len(inputs), "n_password": types.count("password"),
        "n_hidden": types.count("hidden"), "n_email_inputs": types.count("email") + types.count("tel"),
        "form_external": f_ext, "form_action_empty": f_empty, "form_action_php": f_php,
        "form_action_mailto": f_mail, "form_get_password": f_get_pw,
        "n_links_log": _log(n_links), "link_empty_ratio": round(empty / n_links, 4) if n_links else 0.0,
        "link_external_ratio": round(len(ext_regs) / n_links, 4) if n_links else 0.0,
        "link_top_ext_share": round(top_n / n_links, 4) if n_links else 0.0, "link_top_ext_is_brand": top_is_brand,
        "n_scripts": len(scripts),
        "script_external_ratio": round(sum(1 for s in src_scripts if ext(s)) / len(src_scripts), 4) if src_scripts else 0.0,
        "inline_script_kb_log": _log(len(inline) / 1024), "n_css": len(soup.find_all("link", rel="stylesheet")),
        "n_img": len(imgs), "img_external_ratio": round(sum(1 for s in imgs if s and not s.startswith("data:") and ext(s))
                                                        / len(imgs), 4) if imgs else 0.0,
        "img_data_uri": sum(1 for s in imgs if s.startswith("data:")), "n_iframe": len(iframes),
        "iframe_external": sum(1 for s in iframes if s and ext(s)), "obfuscation": min(obf, 50),
        "js_redirect": int(bool(re.search(r"(window|document|top)\.location(\.href)?\s*=|location\.replace\(", low))),
        "meta_refresh": int(bool(soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)}))),
        "disable_rightclick": int("contextmenu" in low and "preventdefault" in low),
        "brand_title_mismatch": int(bool(title_mis)), "brand_text_mismatch": min(len(text_mis), 5),
        "brand_mentions": min(len(_BRAND_RE.findall(tlow[:20000])), 30),
        "cred_words": min(len(CRED_WORDS.findall(tlow[:20000])), 30),
        "urgency_words": min(len(URGENCY.findall(tlow[:20000])), 10),
        "has_copyright": int("©" in text or "copyright" in tlow or "&copy;" in low),
        "copyright_year": int(cy.group(1)) - 2000 if cy else 0,
        "has_social": int(any(s in hrefs_low for s in SOCIAL)),
        "has_privacy_link": int(bool(re.search(r"privacy|terms|الخصوصية|الشروط", hrefs_low + " " + tlow[-3000:]))),
        "has_nav": int(bool(soup.find("nav"))), "n_internal_links_log": _log(max(internal, 0)),
        "has_captcha": int(any(k in low for k in ("recaptcha", "hcaptcha", "turnstile", "captcha"))),
        "autocomplete_off": int('autocomplete="off"' in low),
        "telegram_or_discord_api": int(any(k in low for k in ("api.telegram.org", "discord.com/api/webhooks",
                                                               "discordapp.com/api/webhooks"))),
    }
    f["info"] = {"title": title[:200], "brands_not_owned": sorted(set(title_mis + text_mis))[:5],
                 "top_external_domain": top_ext, "page_reg": page_reg}
    return f


# ---------------------------------------------------------------------------------------------------------------
# Static HTML analysis, extra indicators (v3). Still NO code is executed: everything is read from the markup/text.
# `extract_static` = v2 features + EXTRA_FEATURES + a readable list of findings ("indicators") for the report.
# The deployed models use FEATURES only; models trained on the larger data set use FEATURES + EXTRA_FEATURES.
# ---------------------------------------------------------------------------------------------------------------
EXTRA_FEATURES = [
    "n_user_fields", "pw_form_has_user_field", "n_login_forms", "form_hidden_ratio", "form_onsubmit_js",
    "js_eval_atob", "js_fromcharcode", "js_long_blob", "js_hex_escapes_log", "js_document_write",
    "js_location_external", "js_window_open", "js_keylog_events", "js_xhr_post_external",
    "iframe_hidden", "iframe_srcdoc", "meta_refresh_external", "noscript_redirect", "base_href_external",
    "js_links", "n_ext_hosts_log", "ext_script_ip_or_paste", "ext_css_external_ratio", "ext_cdn_only_page",
    "text_to_html_ratio", "title_login_words", "has_login_text_no_form", "n_buttons_submit", "has_file_input",
    "link_anchor_text_mismatch",
]
_PASTE_HOSTS = ("pastebin.", "githubusercontent.", "gist.", "ngrok", "000webhost", "glitch.me", "workers.dev",
                "web.app", "firebaseapp", "herokuapp", "repl.co", "netlify.app", "pages.dev", "blogspot.")
_IP_HOST = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_LOGIN_TXT = re.compile(r"(sign in|log in|login|password|كلمة المرور|تسجيل الدخول|verify your|confirm your)", re.I)
_USER_NAMES = re.compile(r"(user|email|e-mail|login|phone|mobile|account|name|id|tel|mail|identifier)", re.I)


def extract_static(soup, html, page_url, reg_of):
    """v2 features + EXTRA_FEATURES (+ 'indicators': list of (severity, text) for the report). No JavaScript is run."""
    f = extract(soup, html, page_url, reg_of)
    low = html.lower()
    page_reg = reg_of((urlparse(page_url).hostname or "").lower())

    def host(u):
        try:
            return (urlparse(urljoin(page_url, u)).hostname or "").lower()
        except ValueError:
            return ""

    def is_ext(u):
        h = host(u)
        return bool(h) and reg_of(h) != page_reg

    forms = soup.find_all("form")
    inputs = soup.find_all("input")
    visible = [i for i in inputs if (i.get("type") or "text").lower() not in ("hidden", "submit", "button", "image", "reset", "checkbox", "radio")]
    user_fields = [i for i in visible if (i.get("type") or "text").lower() in ("text", "email", "tel") or
                   _USER_NAMES.search(" ".join([i.get("name") or "", i.get("id") or "", i.get("placeholder") or "", i.get("autocomplete") or ""]))]
    user_fields = [i for i in user_fields if (i.get("type") or "text").lower() != "password"]
    pw_forms = [fm for fm in forms if fm.find("input", {"type": "password"})]
    login_forms = [fm for fm in pw_forms if any((i.get("type") or "text").lower() in ("text", "email", "tel") for i in fm.find_all("input"))]
    hid = sum(1 for i in inputs if (i.get("type") or "").lower() == "hidden")
    scripts = soup.find_all("script")
    inline = "\n".join(s.string or s.get_text() or "" for s in scripts if not s.get("src"))
    il = inline.lower()
    src = [s.get("src") for s in scripts if s.get("src")]
    sc_hosts = [host(s) for s in src]
    iframes = soup.find_all("iframe")

    def hidden_iframe(fr):
        st = (fr.get("style") or "").replace(" ", "").lower()
        return (fr.get("width") in ("0", "1") or fr.get("height") in ("0", "1") or "display:none" in st or "visibility:hidden" in st
                or "width:0" in st or "height:0" in st or fr.get("hidden") is not None)

    mr = soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)})
    mr_ext = 0
    if mr and mr.get("content"):
        m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", mr["content"], re.I)
        mr_ext = int(bool(m and is_ext(m.group(1).strip())))
    nos = " ".join(n.decode() for n in soup.find_all("noscript")).lower()
    base = soup.find("base", href=True)
    css = [l.get("href") for l in soup.find_all("link", rel="stylesheet") if l.get("href")]
    ext_hosts = {host(u) for u in src + css if u and host(u) and is_ext(u)}
    loc_ext = 0
    for m in re.finditer(r"(?:window\.|document\.|top\.)?location(?:\.href)?\s*=\s*['\"]([^'\"]+)['\"]", inline):
        if m.group(1).startswith(("http", "//")) and is_ext(m.group(1)):
            loc_ext = 1
            break
    xhr = int(bool(re.search(r"(fetch\(|xmlhttprequest|\$\.post\(|\$\.ajax\()", il)) and bool(re.search(r"https?://[^'\"\s]+", inline)) and
              any(is_ext(u) for u in re.findall(r"https?://[^'\"\s)]+", inline)[:30]))
    blobs = [len(b) for b in re.findall(r"[A-Za-z0-9+/=]{400,}", inline)]
    hex_esc = len(re.findall(r"\\x[0-9a-f]{2}|\\u[0-9a-f]{4}", il))
    anchors = soup.find_all("a", href=True)
    mism = 0
    for a in anchors[:300]:
        t = a.get_text(" ", strip=True).lower()
        m = re.search(r"((?:[a-z0-9-]+\.)+[a-z]{2,})", t)
        if m and "." in m.group(1) and a["href"].startswith("http"):
            hh = host(a["href"])
            if hh and reg_of(m.group(1)) != reg_of(hh):
                mism += 1
    text = soup.get_text(" ", strip=True)
    title = (soup.title.string or "") if soup.title and soup.title.string else ""
    jslinks = sum(1 for a in anchors if a["href"].strip().lower().startswith("javascript:"))
    all_cdn = bool(sc_hosts) and all(("cdn" in h or "googleapis" in h or "gstatic" in h or "jsdelivr" in h or "cloudflare" in h or "unpkg" in h or not h or reg_of(h) == page_reg) for h in sc_hosts)

    ex = {
        "n_user_fields": min(len(user_fields), 10), "pw_form_has_user_field": int(bool(login_forms)),
        "n_login_forms": min(len(login_forms), 5),
        "form_hidden_ratio": round(hid / len(inputs), 4) if inputs else 0.0,
        "form_onsubmit_js": sum(1 for fm in forms if fm.get("onsubmit")),
        "js_eval_atob": int("eval(" in il and ("atob(" in il or "unescape(" in il)),
        "js_fromcharcode": min(il.count("fromcharcode"), 20), "js_long_blob": min(len(blobs), 10),
        "js_hex_escapes_log": _log(hex_esc), "js_document_write": min(il.count("document.write"), 20),
        "js_location_external": loc_ext, "js_window_open": min(il.count("window.open"), 10),
        "js_keylog_events": int(bool(re.search(r"addeventlistener\(\s*['\"](keydown|keypress|keyup)['\"]", il)) and "password" in low),
        "js_xhr_post_external": xhr,
        "iframe_hidden": sum(1 for fr in iframes if hidden_iframe(fr)), "iframe_srcdoc": sum(1 for fr in iframes if fr.get("srcdoc")),
        "meta_refresh_external": mr_ext, "noscript_redirect": int("refresh" in nos or "location" in nos),
        "base_href_external": int(bool(base and is_ext(base["href"]))), "js_links": min(jslinks, 50),
        "n_ext_hosts_log": _log(len(ext_hosts)),
        "ext_script_ip_or_paste": int(any(_IP_HOST.match(h) or any(p in h for p in _PASTE_HOSTS) for h in sc_hosts if h and h != page_reg)),
        "ext_css_external_ratio": round(sum(1 for u in css if is_ext(u)) / len(css), 4) if css else 0.0,
        "ext_cdn_only_page": int(all_cdn),
        "text_to_html_ratio": round(min(len(text) / max(len(html), 1), 1.0), 4),
        "title_login_words": int(bool(_LOGIN_TXT.search(title))),
        "has_login_text_no_form": int(bool(_LOGIN_TXT.search(text[:5000])) and not forms),
        "n_buttons_submit": min(len(soup.find_all("button")) + sum(1 for i in inputs if (i.get("type") or "").lower() == "submit"), 20),
        "has_file_input": int(any((i.get("type") or "").lower() == "file" for i in inputs)),
        "link_anchor_text_mismatch": min(mism, 20),
    }
    f.update(ex)
    ind = []
    if f["form_external"] and f["n_password"]:
        ind.append(("high", "نموذج كلمة المرور يرسل البيانات إلى دومين آخر"))
    if f["form_action_mailto"]:
        ind.append(("high", "النموذج يرسل البيانات عبر البريد (mailto)"))
    if ex["js_keylog_events"]:
        ind.append(("high", "سكربت يراقب ضغطات المفاتيح في صفحة فيها كلمة مرور"))
    if f["telegram_or_discord_api"]:
        ind.append(("high", "الصفحة ترسل إلى Telegram/Discord API (نمط معروف لسرقة البيانات)"))
    if ex["js_eval_atob"] or ex["js_long_blob"]:
        ind.append(("medium", "جافاسكريبت مشفّر/مُخفى (eval + atob أو كتلة Base64 طويلة)"))
    if ex["iframe_hidden"]:
        ind.append(("medium", f"{ex['iframe_hidden']} iframe مخفي"))
    if ex["meta_refresh_external"] or ex["js_location_external"]:
        ind.append(("medium", "تحويل تلقائي إلى موقع خارجي"))
    if ex["ext_script_ip_or_paste"]:
        ind.append(("medium", "سكربت محمّل من IP مباشر أو خدمة استضافة مؤقتة"))
    if ex["link_anchor_text_mismatch"]:
        ind.append(("medium", f"{ex['link_anchor_text_mismatch']} رابط نصه يوحي بدومين مختلف عن وجهته"))
    if ex["base_href_external"]:
        ind.append(("medium", "وسم base يغيّر جميع الروابط النسبية إلى دومين خارجي"))
    if f["disable_rightclick"]:
        ind.append(("low", "منع النقر الأيمن"))
    if ex["has_file_input"]:
        ind.append(("low", "حقل رفع ملف"))
    f["indicators"] = ind
    return f


# Derived features (computed from the 49 stored features, so old and new training data both have them and the live site computes them identically)
DERIVED = ["brand_owned_present", "login_shell", "pw_brand_unowned", "cred_form_external", "brand_owned_login", "ext_heavy_shell"]


def derive(f):
    """dict of page features -> dict of DERIVED. `brand_owned_present`: a brand is shown and no brand is shown that the page's own domain does not own."""
    owned = int(f.get("brand_mentions", 0) > 0 and not f.get("brand_title_mismatch", 0) and not f.get("brand_text_mismatch", 0))
    pw = f.get("n_password", 0) > 0 or f.get("n_login_forms", 0) > 0
    shell = int((f.get("n_forms", 0) > 0 or f.get("n_inputs", 0) > 0) and f.get("text_words_log", 0) < 3.0)
    unowned = int(pw and (f.get("brand_title_mismatch", 0) or f.get("brand_text_mismatch", 0) > 0))
    return {"brand_owned_present": owned, "login_shell": shell, "pw_brand_unowned": unowned,
            "cred_form_external": int(pw and f.get("form_external", 0) > 0), "brand_owned_login": int(owned and (pw or f.get("n_email_inputs", 0) > 0)),
            "ext_heavy_shell": int(f.get("n_scripts", 0) >= 3 and f.get("script_external_ratio", 0) > 0.8 and f.get("text_words_log", 0) < 3.0)}
