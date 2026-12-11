"""Attack intent. Primary signal: the trained intent model (ml/train_intent.py, TF-IDF + logistic regression on
hand-labelled phishing pages, portable JSON). The transparent rules below stay as supporting evidence and as the
fallback when the page could not be loaded."""

import json
import math
import os
import re

from .. import config

MODEL = os.path.join(config.ROOT, "ml", "models", "intent", "v1", "model.json")
_M = {}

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
        add("credential_theft", "حقل كلمة مرور في الصفحة")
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
    if (content or {}).get("status") == "ok" and _model():
        mp = model_predict(facts.get("title", ""), page_text, url,
                           {"password_fields": facts.get("password_fields"), "inputs": facts.get("inputs", 0),
                            "email_fields": facts.get("email_fields", 0)})
        if mp:
            out["model"] = mp
            out["method"] = "نموذج النية المدرَّب (intent-v1) + قواعد داعمة"
            key = mp["intent"]
            why = [f"النموذج المدرَّب ({mp['confidence']:.0%})"] + (["كلمات مؤثرة: " + "، ".join(mp["top_terms"][:3])]
                                                                    if mp["top_terms"] else [])
            labels = [l for l in out["labels"] if l["key"] != key]
            out["labels"] = [{"key": key, "name": LABELS.get(key, key), "why": why + found.get(key, []),
                              "primary": True}] + labels
    return out


STRUCTURAL = ("حقل كلمة مرور", "حقول بطاقة", "يطلب رمز", "ملف تنفيذي", "اسم علامة تجارية + كلمات دخول", "النموذج المدرَّب")


def assess(out, verdict):
    """Separate INTENT from RISK. Risk says how dangerous; intent says what the attacker wants, and only when evidence supports it.
    Adds per-label confidence (structural page evidence counts more than a lone keyword) and an overall assessment:
    legitimate | confirmed | likely | insufficient."""
    labels = out.get("labels") or []
    if verdict == "Safe":
        out.update(labels=[], assessment="legitimate", note="لا يُعرض هدف هجوم لأن الحكم آمن؛ الصفحة تبدو نشاطًا شرعيًا.")
        return out
    for l in labels:
        why = l.get("why") or []
        structural = sum(any(k in w for k in STRUCTURAL) for w in why)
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
    return out
