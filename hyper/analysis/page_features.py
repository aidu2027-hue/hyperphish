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
