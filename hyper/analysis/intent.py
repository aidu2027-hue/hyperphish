"""Attack intent (multi-label). Current version: transparent rules over observed evidence.
Status shown in the UI: PROTOTYPE (rules). The trained intent model replaces it in week 2."""

BANK_WORDS = ("bank", "chase", "citibank", "hsbc", "wells fargo", "online banking", "account number", "iban")
CRYPTO_WORDS = ("wallet", "seed phrase", "recovery phrase", "metamask", "binance", "coinbase", "crypto",
                "private key")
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
}


def analyze(url, url_layer, content):
    facts = (content or {}).get("facts", {})
    text = " ".join([facts.get("title", ""), " ".join(facts.get("brands_on_page", [])), url.lower()]).lower()
    found = {}

    def add(key, why):
        found.setdefault(key, []).append(why)

    if facts.get("password_fields") or facts.get("external_login_forms"):
        add("credential_theft", "حقل كلمة مرور في الصفحة")
    if any(e.get("type") == "brand_not_owner" for e in url_layer.get("evidence", [])) and "login" in url.lower():
        add("credential_theft", "اسم علامة تجارية + كلمات دخول في الرابط")
    if facts.get("card_fields"):
        add("payment_theft", "حقول بطاقة دفع")
    if any(w in text for w in BANK_WORDS):
        add("banking_fraud", "كلمات أو علامات بنكية")
    if any(w in text for w in CRYPTO_WORDS):
        add("crypto_theft", "كلمات محافظ / عملات رقمية")
    if facts.get("otp_fields"):
        add("otp_theft", "يطلب رمز تحقق")
    if any(w in text for w in DELIVERY_WORDS):
        add("delivery_scam", "كلمات طرود / شحن")
    if url.lower().split("?")[0].endswith(MALWARE_EXT):
        add("malware_delivery", "الرابط يشير إلى ملف تنفيذي أو مضغوط")
    return {"layer": "intent", "status": "ok", "method": "قواعد (نموذج أولي)",
            "labels": [{"key": k, "name": LABELS[k], "why": v} for k, v in found.items()]}
