"""Attack intent. Primary signal: the trained intent model (ml/train_intent.py, TF-IDF + logistic regression on
hand-labelled phishing pages, portable JSON). The transparent rules below stay as supporting evidence and as the
fallback when the page could not be loaded."""

import json
import math
import os
import re

from .. import config

MODEL = os.path.join(config.ROOT, "ml", "models", "intent", "v1", "model.json")
OVR_DIR = os.path.join(config.ROOT, "ml", "models", "intent", "ovr_v1")
TEXT_DIR = os.path.join(config.ROOT, "ml", "models", "intent", "text_v2")
_M = {}
_OVR = {}
_TXT = {}

BANK_WORDS = ("bank", "chase", "citibank", "hsbc", "wells fargo", "online banking", "account number", "iban", "bancolombia",
              "internet banking", "e-banking", "mobile banking", "sign on to view", "routing number", "santander", "barclays")
CRYPTO_WORDS = ("wallet", "seed phrase", "recovery phrase", "metamask", "binance", "coinbase", "crypto",
                "private key", "usdt", "airdrop", "ledger", "trust wallet", "phantom", "web3", "connect wallet", "walletconnect",
                "bitcoin", "ethereum", "token claim", "staking")
PRIZE_WORDS = ("hadiah", "pemenang", "undian", "giveaway", "you have won", "you've won", "congratulations", "lottery", "prize",
               "claim your reward", "winner", "free gift", "jackpot", "casino", "slot", "betting", "investment plan", "guaranteed profit",
               "tech support", "your computer is infected", "call this number")
# software-download / "paste this command" lures (fake extensions, game cheats, launchers, ClickFix human-verification)
MALWARE_WORDS = ("shader", "cheat", "crack", "keygen", "mod menu", "launcher", "setup.exe", ".apk", "run as administrator", "win+r",
                 "ctrl+v", "paste the command", "press windows key", "dlss")
HUMAN_VERIFY = ("verify you are human", "verify human", "human verification", "i'm not a robot", "i am not a robot", "complete the verification")
DELIVERY_WORDS = ("parcel", "delivery", "shipment", "tracking", "dhl", "fedex", "usps", "aramex", "redelivery")
MALWARE_EXT = (".exe", ".scr", ".msi", ".apk", ".iso", ".zip", ".rar", ".js", ".vbs", ".hta")

LABELS = {
    "credential_theft": "سرقة بيانات الدخول",
    "payment_theft": "سرقة بطاقات الدفع",
    "banking_fraud": "احتيال بنكي",
    "crypto_theft": "سرقة العملات الرقمية",
    "otp_theft": "سرقة رمز OTP / الاستيلاء على الحساب",
    "delivery_scam": "احتيال الشحن والطرود",
    "malware_delivery": "نشر برمجيات خبيثة",
    "scam_other": "احتيال آخر (جوائز/استثمار/دعم فني/متجر وهمي)",
    "personal_data": "سرقة بيانات شخصية",
    "financial_theft": "سرقة مالية (محافظ أو حسابات بنكية)",
}


def _has(text, words):
    """Whole-word match for short words ('bank' must not match 'bankruptcy', 'slot' not 'slotted'); substring for longer phrases."""
    return any((re.search(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", text) if len(w) <= 7 else w in text) for w in words)


def _model():
    if not _M and os.path.exists(MODEL):
        with open(MODEL, encoding="utf-8") as f:
            m = json.load(f)
        m["vocab"] = {t: i for i, t in enumerate(m["terms"])}
        _M.update(m)
    return _M


def _ovr():
    """The three one-vs-rest intent models (credential / financial / malware-scam). Only the ones that passed the quality gate
    (metadata deploy=true) are used; the rest stay out so a weak model never labels a page."""
    if not _OVR:
        try:
            with open(os.path.join(OVR_DIR, "metadata.json"), encoding="utf-8") as f:
                meta = json.load(f)
            for name, info in (meta.get("models") or {}).items():
                if info.get("deploy"):
                    with open(os.path.join(OVR_DIR, name + ".json"), encoding="utf-8") as f:
                        m = json.load(f)
                    m["vocab"] = {t: i for i, t in enumerate(m["terms"])}
                    m["cv"] = info
                    _OVR[name] = m
        except (OSError, ValueError, KeyError):
            pass
        _OVR.setdefault("_loaded", True)
    return {k: v for k, v in _OVR.items() if k != "_loaded"}


def _text_heads():
    """Text-only heads (ml/train_intent_text.py): they predict, from wording alone, structural intents (card fields, one-time-code fields) learned from
    ~6k real phishing snapshots. Used ONLY when the page's own form evidence is absent, and shown as a text estimate. Only heads that passed the gate load
    (the credential head did not: external gold AUC 0.84 < 0.85)."""
    if not _TXT:
        try:
            with open(os.path.join(TEXT_DIR, "metadata.json"), encoding="utf-8") as f:
                meta = json.load(f)
            for name, info in (meta.get("models") or {}).items():
                if info.get("deploy"):
                    with open(os.path.join(TEXT_DIR, name + ".json"), encoding="utf-8") as f:
                        m = json.load(f)
                    m["vocab"] = {t: i for i, t in enumerate(m["terms"])}
                    m["cv"] = info
                    _TXT[name] = m
        except (OSError, ValueError, KeyError):
            pass
        _TXT.setdefault("_loaded", True)
    return {k: v for k, v in _TXT.items() if k != "_loaded"}


def text_predict(title, text, url):
    heads = _text_heads()
    if not heads or len(text or "") < 200:
        return {}
    u = re.sub(r"[^a-z0-9]+", " ", (url or "").lower())
    toks = re.findall(r"(?u)\b\w\w+\b", " ".join([title] * 2 + [text[:2000], u]).lower())
    grams = toks + [a + " " + b for a, b in zip(toks, toks[1:])]
    out = {}
    for name, m in heads.items():
        tf = {}
        for g in grams:
            j = m["vocab"].get(g)
            if j is not None:
                tf[j] = tf.get(j, 0) + 1
        if not tf:
            continue
        vals = {j: (1 + math.log(c)) * m["idf"][j] for j, c in tf.items()}
        norm = math.sqrt(sum(v * v for v in vals.values()))
        z = m["intercept"] + sum(m["coef"][j] * v / norm for j, v in vals.items())
        p = 1 / (1 + math.exp(-z))
        out[name] = {"prob": round(p, 3), "threshold": m["threshold"], "hit": p >= m["threshold"], "cv_f1": m["cv"].get("cv_f1"),
                     "cv_precision": m["cv"].get("cv_precision"), "cv_recall": m["cv"].get("cv_recall"), "positives": m["cv"].get("positives")}
    return out


def _doc(title, text, url, facts):
    hints = []
    if facts.get("password_fields"):
        hints.append("__has_password_field__")
    if facts.get("email_fields"):
        hints.append("__has_email_or_phone_field__")
    if facts.get("inputs", 0) >= 4:
        hints.append("__many_fields__")
    u = re.sub(r"[^a-z0-9]+", " ", url.lower())
    return " ".join([title] * 2 + [text[:2000], u] + hints).lower()


def ovr_predict(title, text, url, facts):
    """{goal: {prob, threshold, hit, top_terms}} for each deployed goal model (same TF-IDF + logistic maths as ml/train_intent_ovr.py)."""
    models = _ovr()
    if not models:
        return {}
    toks = re.findall(r"(?u)\b\w\w+\b", _doc(title, text, url, facts))
    grams = toks + [a + " " + b for a, b in zip(toks, toks[1:])]
    out = {}
    for name, m in models.items():
        tf = {}
        for g in grams:
            j = m["vocab"].get(g)
            if j is not None:
                tf[j] = tf.get(j, 0) + 1
        if not tf:
            continue
        vals = {j: (1 + math.log(c)) * m["idf"][j] for j, c in tf.items()}
        norm = math.sqrt(sum(v * v for v in vals.values()))
        z = m["intercept"] + sum(m["coef"][j] * v / norm for j, v in vals.items())
        p = 1 / (1 + math.exp(-z))
        top = sorted(((m["terms"][j], m["coef"][j] * v / norm) for j, v in vals.items()), key=lambda t: -t[1])[:4]
        out[name] = {"prob": round(p, 3), "threshold": m["threshold"], "hit": p >= m["threshold"], "top_terms": [t for t, w in top if w > 0],
                     "cv_f1": m["cv"].get("cv_f1"), "cv_precision": m["cv"].get("cv_precision"), "cv_recall": m["cv"].get("cv_recall"), "positives": m["cv"].get("positives")}
    return out


def model_predict(title, text, url, facts):
    """Same document + TF-IDF maths as ml/train_intent.py (word 1-2-grams, sublinear tf, l2)."""
    m = _model()
    if not m:
        return None
    hints = []
    if facts.get("password_fields"):
        hints.append("__has_password_field__")
    if facts.get("email_fields"):
        hints.append("__has_email_or_phone_field__")
    if facts.get("inputs", 0) >= 4:
        hints.append("__many_fields__")
    u = re.sub(r"[^a-z0-9]+", " ", url.lower())
    doc = " ".join([title] * 2 + [text[:2000], u] + hints).lower()
    toks = re.findall(r"(?u)\b\w\w+\b", doc)
    grams = toks + [a + " " + b for a, b in zip(toks, toks[1:])]
    tf = {}
    for g in grams:
        j = m["vocab"].get(g)
        if j is not None:
            tf[j] = tf.get(j, 0) + 1
    if not tf:
        return None
    vals = {j: (1 + math.log(c)) * m["idf"][j] for j, c in tf.items()}
    norm = math.sqrt(sum(v * v for v in vals.values()))
    scores = [b + sum(row[j] * v / norm for j, v in vals.items()) for row, b in zip(m["coef"], m["intercept"])]
    mx = max(scores)
    ex = [math.exp(s - mx) for s in scores]
    probs = {c: e / sum(ex) for c, e in zip(m["classes"], ex)}
    best = max(probs, key=probs.get)
    top_terms = sorted(((m["terms"][j], m["coef"][m["classes"].index(best)][j] * v / norm) for j, v in vals.items()),
                       key=lambda t: -t[1])[:5]
    return {"intent": best, "confidence": round(probs[best], 3),
            "probs": {k: round(v, 3) for k, v in sorted(probs.items(), key=lambda kv: -kv[1])},
            "top_terms": [t for t, w in top_terms if w > 0]}


def rules_primary(r):
    """The old keyword rules applied to a collected page row (used only to compare against the model)."""
    f = r.get("features", {})
    text = (r.get("info", {}).get("title", "") + " " + r.get("text", "")[:2000] + " " + r.get("url", "")).lower()
    if _has(text, CRYPTO_WORDS):
        return "crypto_theft"
    if _has(text, DELIVERY_WORDS):
        return "delivery_scam"
    if r.get("url", "").lower().split("?")[0].endswith(MALWARE_EXT):
        return "malware_delivery"
    if _has(text, BANK_WORDS) or re.search(r"card number|cvv|billing", text):
        return "payment_theft"
    if f.get("n_password"):
        return "credential_theft"
    return "scam_other"


def analyze(url, url_layer, content):
    facts = (content or {}).get("facts", {})
    page_text = (content or {}).get("page_text") or ""
    text = " ".join([facts.get("title", ""), " ".join(facts.get("brands_on_page", [])), url.lower(), page_text[:2500]]).lower()
    found = {}

    def add(key, why):
        found.setdefault(key, []).append(why)

    if facts.get("password_fields") or facts.get("external_login_forms"):
        add("credential_theft", "حقل كلمة مرور في الصفحة (موجود في كل صفحة دخول شرعية أيضًا، فلا يكفي وحده)")
    if facts.get("external_login_forms"):
        add("credential_theft", "نموذج دخول يرسل البيانات إلى نطاق خارجي")
    if any(e.get("type") == "brand_not_owner" for e in url_layer.get("evidence", [])) and "login" in url.lower():
        add("credential_theft", "اسم علامة تجارية + كلمات دخول في الرابط")
    if facts.get("card_fields"):
        add("payment_theft", "حقول بطاقة دفع")
    if _has(text, BANK_WORDS):
        add("banking_fraud", "كلمات أو علامات بنكية")
    if _has(text, CRYPTO_WORDS):
        add("crypto_theft", "كلمات محافظ / عملات رقمية")
    if facts.get("otp_fields"):
        add("otp_theft", "يطلب رمز تحقق")
    if _has(text, DELIVERY_WORDS):
        add("delivery_scam", "كلمات طرود / شحن")
    if url.lower().split("?")[0].endswith(MALWARE_EXT):
        add("malware_delivery", "الرابط يشير إلى ملف تنفيذي أو مضغوط")
    if _has(text, PRIZE_WORDS):
        add("scam_other", "جوائز / ربح مضمون / كازينو / دعم فني مزيف")
    if (_has(text, MALWARE_WORDS) and ("download" in text or "install" in text)) or \
            (_has(text, HUMAN_VERIFY) and any(w in text for w in ("win+r", "ctrl+v", "paste", "telegram", "bot"))):
        add("malware_delivery", "تحميل / تثبيت برنامج أو أمر يُطلب لصقه (امتداد، لعبة، تحقق بشري مزيف)")
    out = {"layer": "intent", "status": "ok", "method": "قواعد شفافة",
           "labels": [{"key": k, "name": LABELS[k], "why": v} for k, v in found.items()]}
    if (content or {}).get("status") == "ok" and _ovr():
        ov = ovr_predict(facts.get("title", ""), page_text, url, {"password_fields": facts.get("password_fields"), "inputs": facts.get("inputs", 0),
                                                                  "email_fields": facts.get("email_fields", 0)})
        if ov:
            out["ovr"] = ov
            out["method"] = "نماذج نية مدرَّبة (واحد لكل هدف، المعتمَد منها فقط) + قواعد داعمة"
            for goal, r in ov.items():
                if not r["hit"]:
                    continue
                key = "credential_theft" if goal == "credential_theft" else (
                    "crypto_theft" if _has(text, CRYPTO_WORDS) else "banking_fraud" if _has(text, BANK_WORDS) else "financial_theft")
                why = [f"النموذج المدرَّب ({goal}) احتمال {r['prob']:.0%}"] + (["كلمات مؤثرة: " + "، ".join(_terms(r["top_terms"]))] if _terms(r["top_terms"]) else [])
                existing = next((l for l in out["labels"] if l["key"] == key), None)
                if existing:
                    existing["why"] = why + existing["why"]
                else:
                    out["labels"].append({"key": key, "name": LABELS[key], "why": why})
    if (content or {}).get("status") == "ok" and _text_heads():
        th = text_predict(facts.get("title", ""), page_text, url)
        if th:
            out["text_heads"] = th
            for goal, r in th.items():
                key = {"payment_theft": "payment_theft", "otp_theft": "otp_theft"}.get(goal)
                structural = bool(facts.get("card_fields")) if goal == "payment_theft" else bool(facts.get("otp_fields"))
                if not r["hit"] or structural or not key:
                    continue
                why = [f"تقدير نصي (نموذج النص v2): احتمال {r['prob']:.0%} من صياغة الصفحة فقط، بلا حقول مؤكِّدة في النموذج"]
                existing = next((l for l in out["labels"] if l["key"] == key), None)
                if existing:
                    existing["why"] = why + existing["why"]
                else:
                    out["labels"].append({"key": key, "name": LABELS[key], "why": why})
    if (content or {}).get("status") == "ok" and _model():
        mp = model_predict(facts.get("title", ""), page_text, url,
                           {"password_fields": facts.get("password_fields"), "inputs": facts.get("inputs", 0),
                            "email_fields": facts.get("email_fields", 0)})
        if mp:
            out["model"] = mp
            out["method"] = "نموذج النية المدرَّب (intent-v1) + قواعد داعمة"
            key = mp["intent"]
            why = [f"النموذج المدرَّب ({mp['confidence']:.0%})"] + (["كلمات مؤثرة: " + "، ".join(_terms(mp["top_terms"]))]
                                                                    if _terms(mp["top_terms"]) else [])
            labels = [l for l in out["labels"] if l["key"] != key]
            out["labels"] = [{"key": key, "name": LABELS.get(key, key), "why": why + found.get(key, []),
                              "primary": True}] + labels
    return out


_JUNK_TERMS = {"www", "http", "https", "com", "net", "org", "html", "htm", "php", "index", "co", "cc", "top", "xyz",
               # hosting platforms and generic web scaffolding explain nothing about intent
               "vercel", "app", "netlify", "github", "io", "pages", "dev", "herokuapp", "web", "firebaseapp", "onrender", "workers",
               "blogspot", "wixsite", "weebly", "glitch", "me"}


def _terms(terms, n=3):
    """Influential words for display, without URL scaffolding such as www / https / com that explains nothing."""
    keep = [t for t in (terms or []) if "__" not in str(t) and not any(p in _JUNK_TERMS for p in str(t).lower().replace(".", " ").replace("-", " ").split())]
    return keep[:n]


MODEL_STRONG = 0.75      # a trained head counts as strong (structural-grade) evidence only above this probability
STRUCTURAL = ("هدف الصفحة المرتبطة", "نموذج دخول يرسل", "حقول بطاقة", "يطلب رمز", "ملف تنفيذي", "اسم علامة تجارية + كلمات دخول", "النموذج المدرَّب")


def goals(layer):
    """Attack goals that may be stated to the user: only when the intent assessment is 'confirmed' or 'likely'."""
    layer = layer or {}
    if layer.get("assessment") in ("confirmed", "likely"):
        return layer.get("labels") or []
    return []


def assess(out, verdict, deceptive=True):
    """Separate INTENT from RISK. Risk says how dangerous; intent says what the attacker wants, and only when evidence supports it.
    Adds per-label confidence (structural page evidence counts more than a lone keyword) and an overall assessment:
    legitimate | confirmed | likely | insufficient."""
    labels = out.get("labels") or []
    if verdict == "Safe":
        out.update(labels=[], assessment="legitimate", note="لا يُعرض هدف هجوم لأن الحكم آمن؛ لا توجد مؤشرات على نشاط خبيث.")
        return out
    for l in labels:
        why = [w for w in (l.get("why") or []) if not w.startswith("كلمات مؤثرة")]   # influential words explain a line, they are not evidence
        structural = 0
        for w in why:
            if w.startswith("النموذج المدرَّب"):
                m = re.search(r"(\d+(?:\.\d+)?)%", w)
                structural += 1 if (m and float(m.group(1)) / 100 >= MODEL_STRONG) else 0
            elif any(k in w for k in STRUCTURAL):
                structural += 1
        l["confidence"] = "high" if structural and len(why) >= 2 else "medium" if structural or len(why) >= 2 else "low"
    labels.sort(key=lambda l: {"high": 0, "medium": 1, "low": 2}[l["confidence"]])
    best = labels[0]["confidence"] if labels else None
    if best in ("high", "medium") and verdict == "Dangerous":
        out["assessment"] = "confirmed" if best == "high" else "likely"
    elif best in ("high", "medium"):
        out["assessment"] = "likely"
    else:
        out["assessment"] = "insufficient"
        out["note"] = ("الأدلة غير كافية لتحديد هدف واضح؛ ما يظهر أدناه مجرد كلمات مرتبطة قد لا تعبّر عن النية." if labels
                       else "الصفحة خطرة أو مشبوهة لكن لا توجد أدلة كافية لتحديد هدفها.")
    if verdict == "Suspicious" and not deceptive and out.get("assessment") in ("confirmed", "likely"):
        # suspicious but nothing shows deception (brand impersonation, a form posting to another domain, a threat-feed listing):
        # a password box alone is on every legitimate login page, so no attacker goal is attributed.
        out["assessment"] = "insufficient"
        out["note"] = ("الصفحة مشبوهة لكن لا يوجد دليل على خداع (انتحال علامة، نموذج يرسل لنطاق خارجي، إدراج في مصدر تهديد)؛ "
                       "وجود حقل كلمة مرور أو نموذج دخول وحده لا يعني سرقة بيانات، فلا يُنسب هدف للمهاجم.")
    return out


# ------------------------------------------------------------- messages and files (email / attachments / HTML files)
CREDENTIAL_WORDS = ("password", "sign in", "log in", "login", "verify your account", "confirm your account", "account will be suspended",
                    "كلمة المرور", "كلمة السر", "تسجيل الدخول", "تحقق من حسابك")
PAYMENT_WORDS = ("card details", "card number", "cvv", "credit card", "billing information", "update your payment", "payment details",
                 "بطاقة الائتمان", "بيانات البطاقة", "رقم البطاقة")
OTP_WORDS = ("verification code", "one-time code", "one time code", "otp", "رمز التحقق", "رمز التأكيد")


def analyze_message(text, title="", evidence_types=(), linked=None, exec_file=False, model_p=None):
    """Intent of an email or file from what it says plus what it links to / carries. Words are weak evidence;
    a linked page with its own confirmed/likely goal, or a bad executable, is strong evidence (see STRUCTURAL).
    linked: {url: intent_layer} for links already scanned by the full engine."""
    text = " ".join([title or "", text or ""]).lower()[:6000]
    found = {}

    def add(key, why):
        found.setdefault(key, []).append(why)

    if _has(text, CREDENTIAL_WORDS):
        add("credential_theft", "لغة تطلب بيانات الدخول في نص الرسالة")
    if _has(text, PAYMENT_WORDS):
        add("payment_theft", "كلمات بيانات بطاقة/دفع في نص الرسالة")
    if _has(text, BANK_WORDS):
        add("banking_fraud", "كلمات أو علامات بنكية في النص")
    if _has(text, CRYPTO_WORDS):
        add("crypto_theft", "كلمات محافظ / عملات رقمية في النص")
    if _has(text, OTP_WORDS):
        add("otp_theft", "يطلب رمز تحقق في النص")
    if _has(text, DELIVERY_WORDS):
        add("delivery_scam", "كلمات طرود / شحن في النص")
    if _has(text, PRIZE_WORDS):
        add("scam_other", "جوائز / ربح مضمون / دعم فني مزيف في النص")
    if exec_file:
        add("malware_delivery", "ملف تنفيذي أو بناء ملف داخل المتصفح (مرفق/ملف مرصود فيه خطر)")
    for u, il in (linked or {}).items():
        for l in goals(il):
            add(l["key"], f"هدف الصفحة المرتبطة ({u[:60]}): {l['name']}")
    if model_p is not None and model_p >= 0.9:
        for k in list(found):
            found[k].append(f"نموذج نص الرسالة يرى أسلوب تصيد بنسبة {model_p:.0%}")
    return {"layer": "intent", "status": "ok", "method": "قواعد شفافة على النص + هدف الصفحات المرتبطة والمرفقات",
            "labels": [{"key": k, "name": LABELS[k], "why": v} for k, v in found.items()]}
