"""Visual brand-impersonation layer (computer vision, no browser needed).

Phishing kits copy the real brand's icon. We compute a perceptual difference-hash (dHash, 64 bit) of the page's favicon
and compare it with reference icons collected from the brands' OFFICIAL pages (ml/models/visual/brand_icons.json,
built by ml/train_page_v2.py). Same-looking icon (Hamming distance <= MATCH_BITS) on a domain the brand does not own
= visual impersonation. Works on Vercel (Pillow only). Full-page screenshots + OCR need a headless browser, which the
free serverless plan cannot run — documented limitation.
"""

import base64
import io
import json
import os
from urllib.parse import urljoin, urlparse

import requests

from .. import config
from . import page_features

DB = os.path.join(config.ROOT, "ml", "models", "visual", "brand_icons.json")
MATCH_BITS = 4
_DB = {}


def dhash(data):
    """64-bit difference hash of an image (PNG/ICO/JPG/GIF/WebP). None if it cannot be decoded."""
    try:
        from PIL import Image
        im = Image.open(io.BytesIO(data))
        if getattr(im, "n_frames", 1) > 1:
            im.seek(0)
        im = im.convert("RGBA")
        bg = Image.new("RGBA", im.size, (255, 255, 255, 255))
        im = Image.alpha_composite(bg, im).convert("L").resize((9, 8), Image.LANCZOS)
        px = list(im.getdata())
    except Exception:
        return None
    if max(px) - min(px) < 8:              # blank / one-colour icon: carries no identity
        return None
    bits = 0
    for r in range(8):
        for c in range(8):
            bits = (bits << 1) | int(px[r * 9 + c] > px[r * 9 + c + 1])
    return bits


def _db():
    if not _DB and os.path.exists(DB):
        with open(DB, encoding="utf-8") as f:
            raw = json.load(f)
        _DB.update({b: [int(h, 16) for h in hs] for b, hs in raw.get("brands", {}).items()})
    return _DB


def match(h):
    """-> (brand, distance) of the closest reference icon, or (None, None)."""
    best = (None, 65)
    for brand, hashes in _db().items():
        for r in hashes:
            d = bin(h ^ r).count("1")
            if d < best[1]:
                best = (brand, d)
    return best if best[1] <= MATCH_BITS else (None, None)


def fetch_icon(page_url, icon_url=None):
    url = icon_url or urljoin(page_url, "/favicon.ico")
    if url.startswith("data:"):
        try:
            return base64.b64decode(url.split(",", 1)[1]) if ";base64" in url[:60] else None
        except (ValueError, IndexError):
            return None
    try:
        from .content import UA, is_internal_host
        if is_internal_host(urlparse(url).hostname or ""):
            return None
        r = requests.get(url, headers={"User-Agent": UA}, timeout=6, stream=True)
        data = r.raw.read(65536, decode_content=True)
        r.close()
        return data if r.status_code == 200 and data else None
    except Exception:
        return None


def analyze(page_url, icon_url, page_reg):
    out = {"layer": "visual", "status": "ok", "method": "favicon dHash vs official brand icons", "evidence": []}
    if not _db():
        out.update(status="unavailable", note="قاعدة أيقونات العلامات التجارية غير موجودة بعد.")
        return out
    data = fetch_icon(page_url, icon_url)
    h = dhash(data) if data else None
    if h is None:
        out.update(status="no_icon", note="لا توجد أيقونة قابلة للتحليل في الصفحة.")
        return out
    brand, dist = match(h)
    out.update(icon_hash=f"{h:016x}", brand=brand, distance=dist)
    if brand and not page_features.brand_owner_ok(brand, page_reg):
        out["evidence"].append({"type": "visual_brand_impersonation", "severity": "high", "observed_in": "visual",
                                "description": f"أيقونة الموقع مطابقة بصريًا لأيقونة «{brand}» (فرق {dist} من 64 بت)، "
                                               f"لكن الدومين {page_reg} لا يتبع {brand}."})
        out["note"] = f"تقليد بصري لعلامة {brand}"
    elif brand:
        out["note"] = f"الأيقونة تخص {brand} والدومين تابع لها فعلًا."
    else:
        out["note"] = "الأيقونة لا تطابق أي علامة تجارية معروفة في قاعدتنا."
    return out
