"""Team-trained content model (content-v1), learned fusion and conformal decision.

* Features: 16 page-structure signals (PhiUSIIL definitions) measured on the live HTML.
* Model: gradient-boosted trees trained by ml/train_content.py, stored as portable JSON (no pickle).
* Explanation: Shapley values estimated by permutation sampling against a legitimate-page background (SHAP).
* Fusion: logistic regression over logit(URL model) and logit(content model), trained on out-of-fold scores.
* Conformal: class-conditional split conformal (alpha = 0.05) -> {phishing} / {legit} / unknown.
"""

import json
import os
import re
from urllib.parse import urljoin, urlparse

import numpy as np

from .. import config

DIR = os.path.join(config.ROOT, "ml", "models", "content", "v1")
SOCIAL = ("facebook.com", "twitter.com", "x.com/", "instagram.com", "linkedin.com", "youtube.com", "tiktok.com")
NAMES_AR = {
    "HasTitle": "وجود عنوان للصفحة", "HasFavicon": "وجود أيقونة الموقع", "Robots": "وسم robots",
    "IsResponsive": "تصميم متجاوب (viewport)", "HasDescription": "وصف meta للصفحة", "NoOfPopup": "نوافذ منبثقة",
    "NoOfiFrame": "عدد iframe", "HasExternalFormSubmit": "نموذج يُرسل لموقع خارجي", "HasSocialNet": "روابط شبكات اجتماعية",
    "HasSubmitButton": "زر إرسال", "HasHiddenFields": "حقول مخفية", "HasPasswordField": "حقل كلمة مرور",
    "Bank": "كلمات بنكية", "Pay": "كلمات دفع", "Crypto": "كلمات عملات رقمية", "HasCopyrightInfo": "حقوق النشر ©",
}
_M = {}


DIR2 = os.path.join(config.ROOT, "ml", "models", "content", "v2")
NAMES_AR.update({
    "has_title": "عنوان للصفحة", "title_len": "طول العنوان", "has_favicon": "أيقونة الموقع",
    "favicon_external": "الأيقونة محمّلة من موقع آخر", "has_description": "وصف meta", "has_viewport": "تصميم متجاوب",
    "has_lang": "لغة الصفحة محددة", "html_kb_log": "حجم الصفحة", "text_words_log": "كمية النص",
    "n_forms": "عدد النماذج", "n_inputs": "عدد الحقول", "n_password": "حقول كلمة مرور", "n_hidden": "حقول مخفية",
    "n_email_inputs": "حقول بريد/هاتف", "form_external": "نموذج يرسل لموقع آخر", "form_action_empty": "نموذج بلا وجهة واضحة",
    "form_action_php": "نموذج يرسل لملف PHP", "form_action_mailto": "نموذج يرسل بالبريد",
    "form_get_password": "كلمة مرور تُرسل في الرابط (GET)", "n_links_log": "عدد الروابط",
    "link_empty_ratio": "نسبة الروابط الفارغة", "link_external_ratio": "نسبة الروابط الخارجية",
    "link_top_ext_share": "تركّز الروابط على موقع خارجي واحد", "link_top_ext_is_brand": "الروابط تشير لعلامة تجارية أخرى",
    "n_scripts": "عدد السكربتات", "script_external_ratio": "سكربتات من مواقع أخرى", "inline_script_kb_log": "حجم السكربت المضمّن",
    "n_css": "ملفات التنسيق", "n_img": "عدد الصور", "img_external_ratio": "صور من مواقع أخرى", "img_data_uri": "صور مضمّنة data:",
    "n_iframe": "عدد iframe", "iframe_external": "iframe خارجي", "obfuscation": "تمويه الكود", "js_redirect": "تحويل بالجافاسكربت",
    "meta_refresh": "تحويل تلقائي meta", "disable_rightclick": "منع الزر الأيمن", "brand_title_mismatch": "علامة تجارية في العنوان لا تملك الدومين",
    "brand_text_mismatch": "علامات تجارية في النص لا تملك الدومين", "brand_mentions": "ذكر علامات تجارية",
    "cred_words": "كلمات بيانات الدخول", "urgency_words": "كلمات استعجال وتهديد", "has_copyright": "حقوق النشر ©",
    "copyright_year": "سنة حقوق النشر", "has_social": "روابط شبكات اجتماعية", "has_privacy_link": "رابط الخصوصية/الشروط",
    "has_nav": "قائمة تنقّل", "n_internal_links_log": "روابط داخلية", "has_captcha": "CAPTCHA",
    "autocomplete_off": "تعطيل الإكمال التلقائي", "telegram_or_discord_api": "إرسال البيانات إلى Telegram/Discord",
})


def _load():
    if not _M:
        try:
            if os.path.exists(os.path.join(DIR2, "model.json")):
                for k, fn in (("model_robust", "model"), ("fusion", "fusion"), ("conformal", "conformal"),
                              ("metadata", "metadata")):
                    with open(os.path.join(DIR2, f"{fn}.json"), encoding="utf-8") as f:
                        _M[k] = json.load(f)
                _M["v2"] = True
            else:
                for k in ("model_robust", "fusion", "conformal", "metadata"):
                    with open(os.path.join(DIR, f"{k}.json"), encoding="utf-8") as f:
                        _M[k] = json.load(f)
            m = _M["model_robust"]
            m["np"] = [{k: np.array(t[k]) for k in t} for t in m["trees"]]
        except (OSError, ValueError):
            _M.clear()
    return _M


def available():
    return bool(_load())


def features(soup, html, page_url, reg_of):
    """Features for the loaded content model (v2: page_features.extract; v1: the 16 PhiUSIIL-style features)."""
    if _load().get("v2"):
        from . import page_features
        return page_features.extract(soup, html, page_url, reg_of)
    return features_v1(soup, html, page_url, reg_of)


def features_v1(soup, html, page_url, reg_of):
    """Measure the 16 features on a parsed page. reg_of(host) -> registered domain."""
    low = html.lower()
    text = re.sub(r"\s+", " ", soup.get_text(" ")).lower()
    page_reg = reg_of(urlparse(page_url).hostname or "")

    def meta(name):
        return 1 if soup.find("meta", attrs={"name": re.compile(f"^{name}$", re.I)}) else 0

    ext_form = 0
    for fm in soup.find_all("form"):
        a = (fm.get("action") or "").strip()
        if a.lower().startswith("http"):
            h = urlparse(urljoin(page_url, a)).hostname or ""
            if h and reg_of(h) != page_reg:
                ext_form = 1
    inputs = soup.find_all("input")
    types = [(i.get("type") or "text").lower() for i in inputs]
    buttons = soup.find_all("button")
    hrefs = " ".join((a.get("href") or "").lower() for a in soup.find_all("a"))
    title = soup.title.string.strip() if soup.title and soup.title.string else ""
    return {
        "HasTitle": 1 if title else 0,
        "HasFavicon": 1 if soup.find("link", rel=lambda r: r and "icon" in " ".join(r).lower()) else 0,
        "Robots": meta("robots"),
        "IsResponsive": meta("viewport"),
        "HasDescription": meta("description"),
        "NoOfPopup": low.count("window.open("),
        "NoOfiFrame": len(soup.find_all("iframe")),
        "HasExternalFormSubmit": ext_form,
        "HasSocialNet": 1 if any(s in hrefs for s in SOCIAL) else 0,
        "HasSubmitButton": 1 if ("submit" in types or "image" in types or
                                 any((b.get("type") or "submit").lower() == "submit" for b in buttons)) else 0,
        "HasHiddenFields": 1 if "hidden" in types else 0,
        "HasPasswordField": 1 if "password" in types else 0,
        "Bank": 1 if re.search(r"\bbank", text) else 0,
        "Pay": 1 if re.search(r"\bpay", text) else 0,
        "Crypto": 1 if re.search(r"\bcrypto", text) else 0,
        "HasCopyrightInfo": 1 if ("©" in text or "copyright" in text or "&copy;" in low) else 0,
    }


def _raw(X):
    m = _load()["model_robust"]
    raw = np.full(len(X), m["baseline"])
    for t in m["np"]:
        node = np.zeros(len(X), dtype=int)
        for _ in range(64):
            leaf = t["is_leaf"][node].astype(bool)
            if leaf.all():
                break
            v = X[np.arange(len(X)), t["feature_idx"][node]]
            left = np.where(np.isnan(v), t["missing_go_to_left"][node].astype(bool), v <= t["num_threshold"][node])
            node = np.where(leaf, node, np.where(left, t["left"][node], t["right"][node]))
        raw += t["value"][node]
    return raw


def proba(X):
    return 1 / (1 + np.exp(-_raw(np.asarray(X, dtype=float))))


def shap_values(x, n_perm=64, seed=0):
    """Shapley values of the log-odds by permutation sampling; background = mean legitimate page."""
    m = _load()
    feats = m["model_robust"]["features"]
    bg = np.array([m["metadata"]["background_mean"][f] for f in feats])
    x = np.asarray(x, dtype=float)
    rng = np.random.RandomState(seed)
    rows, order_list = [], []
    for _ in range(n_perm):
        order = rng.permutation(len(feats))
        cur = bg.copy()
        rows.append(cur.copy())
        for j in order:
            cur[j] = x[j]
            rows.append(cur.copy())
        order_list.append(order)
    vals = _raw(np.array(rows))
    phi = np.zeros(len(feats))
    k = 0
    for order in order_list:
        seq = vals[k:k + len(feats) + 1]
        phi[order] += np.diff(seq)
        k += len(feats) + 1
    phi /= n_perm
    return [{"feature": f, "name": NAMES_AR.get(f, f), "value": float(x[i]), "shap": round(float(phi[i]), 3)}
            for i, f in enumerate(feats)]


def predict(feats):
    m = _load()
    if not m:
        return None
    names = m["model_robust"]["features"]
    feats = {k: v for k, v in feats.items() if k != "info"}
    x = [feats[n] for n in names]
    p = float(proba([x])[0])
    sh = sorted(shap_values(x), key=lambda r: -abs(r["shap"]))
    return {"prob_phishing": round(p, 4), "model_version": m["metadata"]["model_version"],
            "shap": [s for s in sh if abs(s["shap"]) >= 0.01][:8], "features": feats}


# ------------------------------------------------------------------ content v3 (page features v2, trained on old + new data)
V3_DIR = os.path.join(config.ROOT, "ml", "models", "content", "v3")
_V3 = {}


def _v3():
    if "m" not in _V3:
        try:
            with open(os.path.join(V3_DIR, "model.json"), encoding="utf-8") as f:
                m = json.load(f)
            with open(os.path.join(V3_DIR, "metadata.json"), encoding="utf-8") as f:
                m["meta"] = json.load(f)
            m["np"] = [{k: np.array(t[k]) for k in t} for t in m["trees"]]
            _V3["m"] = m
        except Exception:
            _V3["m"] = None
    return _V3["m"]


def v3_available():
    return bool(_v3())


def _raw3(X):
    m = _v3()
    raw = np.full(len(X), m["baseline"])
    for t in m["np"]:
        node = np.zeros(len(X), dtype=int)
        for _ in range(64):
            leaf = t["is_leaf"][node].astype(bool)
            if leaf.all():
                break
            v = X[np.arange(len(X)), t["feature_idx"][node]]
            left = np.where(np.isnan(v), t["missing_go_to_left"][node].astype(bool), v <= t["num_threshold"][node])
            node = np.where(leaf, node, np.where(left, t["left"][node], t["right"][node]))
        raw += t["value"][node]
    return raw


def predict_v3(feats_v2, n_perm=48, seed=0):
    """Page-content score from the 49 static page features (no URL information). Returns None if unavailable/incomplete."""
    m = _v3()
    if not m:
        return None
    names = m["features"]
    try:
        x = np.array([float(feats_v2[n]) for n in names])
    except Exception:
        return None
    p = float(1 / (1 + np.exp(-_raw3(x[None, :])[0])))
    bg = np.array([m["meta"]["background_mean"][f] for f in names])
    rng = np.random.RandomState(seed)
    rows, orders = [], []
    for _ in range(n_perm):
        order = rng.permutation(len(names)); cur = bg.copy(); rows.append(cur.copy())
        for j in order:
            cur[j] = x[j]; rows.append(cur.copy())
        orders.append(order)
    vals = _raw3(np.array(rows)); phi = np.zeros(len(names)); k = 0
    for order in orders:
        phi[order] += np.diff(vals[k:k + len(names) + 1]); k += len(names) + 1
    phi /= n_perm
    sh = sorted(({"feature": f, "name": NAMES_AR.get(f, f), "value": float(x[i]), "shap": round(float(phi[i]), 3)} for i, f in enumerate(names)),
                key=lambda r: -abs(r["shap"]))
    return {"prob_phishing": round(p, 4), "model_version": m["meta"]["model_version"].replace("-candidate", ""),
            "shap": [s for s in sh if abs(s["shap"]) >= 0.01][:8], "features": {k: float(v) for k, v in zip(names, x)}}


def _logit(p):
    p = min(max(p, 1e-4), 1 - 1e-4)
    return float(np.log(p / (1 - p)))


def fuse(p_url, p_content, visual_mismatch=0):
    """Learned fusion + conformal decision. Returns None when a model is missing."""
    m = _load()
    if not m or p_url is None or p_content is None:
        return None
    a, b = _logit(p_url), _logit(p_content)
    w, c = m["fusion"]["coef"], m["fusion"]["intercept"]
    z = c + w[0] * a + w[1] * b + w[2] * a * b + (w[3] * visual_mismatch if len(w) > 3 else 0.0)
    p = 1 / (1 + np.exp(-z))
    q = m["conformal"]["q"]
    in_ph, in_lg = (1 - p) <= q["phishing"], p <= q["legit"]
    decision = "phishing" if in_ph and not in_lg else "legit" if in_lg and not in_ph else "unknown"
    return {"prob_phishing": round(float(p), 4), "decision": decision,
            "prediction_set": [n for n, ok in (("phishing", in_ph), ("legit", in_lg)) if ok],
            "alpha": m["conformal"]["alpha"], "contributions": {"url": round(w[0] * a, 3), "content": round(w[1] * b, 3),
                                                                "interaction": round(w[2] * a * b, 3),
                                                                "visual": round(w[3] * visual_mismatch, 3) if len(w) > 3 else 0.0}}


def lab_metadata():
    """content-v1 report (kept for the history section of the Model Lab)."""
    try:
        with open(os.path.join(DIR, "metadata.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def lab_metadata_v2():
    try:
        with open(os.path.join(DIR2, "metadata.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------------ page stacker (url score + content score + page features)
STACK_DIR = os.path.join(config.ROOT, "ml", "models", "content", "stacker_v1")
_S = {}


def _stack():
    if "m" not in _S:
        try:
            with open(os.path.join(STACK_DIR, "stacker.json"), encoding="utf-8") as f:
                _S["m"] = json.load(f)
        except Exception:
            _S["m"] = None
    return _S["m"]


def stack_available():
    return bool(_stack())


def stack_features(feats_v2):
    """Dict of the 51 page features (page_features.FEATURES) -> list in training order, or None if incomplete."""
    try:
        return [float(feats_v2[k]) for k in _stack()["names"][3:]]
    except Exception:
        return None


def stack(p_url, p_content, feats_v2, visual_mismatch=0):
    """Page-level decision from URL score + content-v1 score + page features. Same output shape as fuse().
    Thresholds come from out-of-fold scores on independent pages (see ml/models/content/stacker_v1/metadata.json) — they are
    operating points, not conformal guarantees, so 'alpha' is None."""
    m = _stack()
    v2 = stack_features(feats_v2) if m else None
    if not m or p_url is None or p_content is None or v2 is None:
        return None
    a, b = _logit(p_url), _logit(p_content)
    x = (np.array([a, b, a * b] + v2) - np.array(m["mean"])) / np.array(m["scale"])
    w = np.array(m["coef"])
    z = float(x @ w + m["intercept"])
    p = 1 / (1 + np.exp(-z))
    in_ph, in_lg = p >= m["phishing_if_p_at_least"], p < m["legit_if_p_below"]
    decision = "phishing" if in_ph else "legit" if in_lg else "unknown"
    page_part = float(x[3:] @ w[3:])
    return {"prob_phishing": round(float(p), 4), "decision": decision,
            "prediction_set": ["phishing"] if in_ph else ["legit"] if in_lg else ["phishing", "legit"],
            "alpha": None, "method": "page-stacker-v1",
            "contributions": {"url": round(float(x[0] * w[0]), 3), "content": round(float(x[1] * w[1] + x[2] * w[2]), 3),
                              "interaction": 0.0, "page_features": round(page_part, 3), "visual": 0.0}}


def stack_content(p_content, feats_v2):
    """Page-CONTENT-only verdict: content-v1 score + the 51 page features, with NO URL/domain information at all.
    Used by the page-content analyser so that it is independent of URL analysis. Returns None if unavailable."""
    if "c" not in _S:
        try:
            with open(os.path.join(STACK_DIR, "stacker_content_only.json"), encoding="utf-8") as f:
                _S["c"] = json.load(f)
        except Exception:
            _S["c"] = None
    m = _S["c"]
    if not m or p_content is None or not feats_v2:
        return None
    try:
        v2 = [float(feats_v2[k]) for k in m["names"][1:]]
    except Exception:
        return None
    x = (np.array([_logit(p_content)] + v2) - np.array(m["mean"])) / np.array(m["scale"])
    w = np.array(m["coef"])
    p = float(1 / (1 + np.exp(-(x @ w + m["intercept"]))))
    decision = "phishing" if p >= m["phishing_if_p_at_least"] else "legit" if p < m["legit_if_p_below"] else "unknown"
    contrib = sorted(zip(m["names"], (x * w).tolist()), key=lambda t: -abs(t[1]))[:6]
    return {"prob_phishing": round(p, 4), "decision": decision, "method": "page-content-stacker-v1",
            "phishing_if_p_at_least": m["phishing_if_p_at_least"], "legit_if_p_below": m["legit_if_p_below"],
            "top_contributions": [{"name": n, "effect": round(v, 3)} for n, v in contrib]}
