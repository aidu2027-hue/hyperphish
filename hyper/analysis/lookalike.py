"""Typosquatting and homoglyph detection for domains.

Checks (deterministic, explainable):
  * punycode / non-ASCII letters that imitate Latin letters (Cyrillic 'а', Greek 'ο', ...)
  * edit distance (Damerau-Levenshtein) to protected brand / top-site names
  * brand name embedded with extra words (paypal-secure-login.com)
  * digit/letter swaps (0->o, 1->l, rn->m, vv->w)
"""

import os

from .. import config

CONFUSABLE = {  # Cyrillic / Greek / Latin look-alikes -> Latin
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h",
    "ԁ": "d", "ɡ": "g", "ⅼ": "l", "ӏ": "l", "α": "a", "ο": "o", "ρ": "p", "ν": "v", "τ": "t", "κ": "k", "ι": "i",
    "ε": "e", "ɑ": "a", "ı": "i", "ł": "l", "ò": "o", "ó": "o", "ô": "o", "ö": "o", "é": "e", "è": "e", "á": "a",
    "à": "a", "ä": "a", "ü": "u", "ú": "u", "í": "i", "ç": "c", "ñ": "n",
}
SWAPS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a"), ("cl", "d")]
BRANDS = ["paypal", "apple", "icloud", "microsoft", "office", "outlook", "google", "gmail", "facebook", "instagram",
          "whatsapp", "netflix", "amazon", "linkedin", "twitter", "dropbox", "adobe", "docusign", "binance", "coinbase",
          "metamask", "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc", "dhl", "fedex", "ups", "usps",
          "aramex", "vodafone", "etisalat", "orange", "fawry", "instapay", "banquemisr", "cibeg", "nbe", "steam",
          "spotify", "yahoo", "telegram", "tiktok", "snapchat", "github", "wetransfer", "sharepoint", "onedrive"]
_TOP = None


def _top_labels(n=300):
    """Names of the most popular sites (from the URL model's trusted list), used as extra protected names."""
    global _TOP
    if _TOP is None:
        _TOP = []
        p = os.path.join(config.ROOT, "ml", "models", "url", "v1", "trusted_domains.txt")
        try:
            with open(p, encoding="utf-8") as f:
                for line in f:
                    lab = line.strip().split(".")[0]
                    if len(lab) >= 5 and lab.isalpha():
                        _TOP.append(lab)
                    if len(_TOP) >= n:
                        break
        except OSError:
            pass
    return _TOP


def damerau(a, b, cap=3):
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            c = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def decode_label(label):
    if label.startswith("xn--"):
        try:
            return label.encode().decode("idna")
        except UnicodeError:
            return label
    return label


def skeleton(label):
    s = "".join(CONFUSABLE.get(ch, ch) for ch in decode_label(label).lower())
    for a, b in SWAPS:
        s = s.replace(a, b)
    return s


def analyze(reg_domain, trusted=False):
    """reg_domain: registered domain, e.g. 'paypa1-login.com'. Returns {'matches': [...], 'evidence': [...]}."""
    out = {"layer": "lookalike", "status": "ok", "matches": [], "evidence": []}
    if not reg_domain or trusted or reg_domain.replace(".", "").isdigit():
        return out
    label = reg_domain.split(".")[0].lower()
    uni = decode_label(label)
    skel = skeleton(label)
    non_ascii = any(ord(ch) > 127 for ch in uni)
    names = BRANDS + [t for t in _top_labels() if t not in BRANDS]
    for name in names:
        if label == name:
            continue  # same name, different ending: handled by the brand_not_owner URL evidence
        dist = damerau(label, name)
        if skel == name and label != name:
            out["matches"].append({"brand": name, "kind": "homoglyph" if non_ascii else "character swap", "distance": dist})
        elif len(name) >= 5 and dist == 1:
            out["matches"].append({"brand": name, "kind": "typo (1 edit)", "distance": 1})
        elif len(name) >= 8 and dist == 2:
            out["matches"].append({"brand": name, "kind": "typo (2 edits)", "distance": 2})
        elif name in BRANDS and len(name) >= 4 and name in skel and skel != name:
            out["matches"].append({"brand": name, "kind": "brand + extra words", "distance": dist})
        if len(out["matches"]) >= 3:
            break
    for m in out["matches"]:
        sev = "high" if m["kind"] in ("homoglyph", "character swap", "typo (1 edit)") else "medium"
        kind_ar = {"homoglyph": "حروف متشابهة الشكل (homoglyph)", "character swap": "استبدال حروف/أرقام",
                   "typo (1 edit)": "خطأ إملائي متعمد (حرف واحد)", "typo (2 edits)": "خطأ إملائي متعمد (حرفان)",
                   "brand + extra words": "اسم العلامة مع كلمات إضافية"}[m["kind"]]
        out["evidence"].append({"type": "lookalike_domain", "severity": sev, "observed_in": "url",
                                "description": f"الدومين {reg_domain} يقلّد اسم {m['brand']} — {kind_ar}."})
    if non_ascii:
        out["evidence"].append({"type": "homoglyph_letters", "severity": "high", "observed_in": "url",
                                "description": f"الدومين يحتوي على حروف غير لاتينية تُعرض هكذا: {uni}."})
    return out
