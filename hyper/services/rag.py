"""Retrieval-augmented assistant: BM25 over the project knowledge base (kb/*.md) + the evidence stored for one scan.

It never invents: every answer is assembled from retrieved passages and names its sources; when nothing relevant is found it says so.
If a local LLM (Ollama) is running it only REPHRASES the retrieved passages (see reports.ollama_available); otherwise the answer is extractive.
"""
import math
import os
import re

from .. import config

KB_DIR = os.path.join(config.ROOT, "kb")
_AR_DIAC = re.compile(r"[ً-ْـ]")
_TOK = re.compile(r"[a-z0-9_]+|[؀-ۿ]+")
STOP = {"the", "a", "an", "is", "are", "of", "to", "in", "and", "or", "what", "why", "how", "does", "do", "this", "that", "for",
        "من", "في", "على", "إلى", "الى", "عن", "ما", "ماذا", "هل", "هذا", "هذه", "ده", "دي", "ايه", "إيه", "ليه", "لماذا", "كيف", "و", "او", "أو", "هو", "هي"}
_CACHE = {}


def norm_tokens(text):
    t = _AR_DIAC.sub("", (text or "").lower())
    t = re.sub("[إأآا]", "ا", t).replace("ى", "ي").replace("ة", "ه")
    out = []
    for w in _TOK.findall(t):
        if w in STOP or len(w) < 2:
            continue
        if re.match(r"[؀-ۿ]", w):
            for pre in ("وال", "بال", "كال", "لل", "ال"):
                if w.startswith(pre) and len(w) - len(pre) >= 3:
                    w = w[len(pre):]
                    break
        out.append(w)
    return out


def _chunks():
    if "chunks" in _CACHE:
        return _CACHE["chunks"]
    chunks = []
    if os.path.isdir(KB_DIR):
        for fn in sorted(os.listdir(KB_DIR)):
            if not fn.endswith(".md"):
                continue
            title, body, cur = fn[:-3], [], None
            for line in open(os.path.join(KB_DIR, fn), encoding="utf-8"):
                line = line.rstrip("\n")
                if line.startswith("# "):
                    title = line[2:].strip()
                elif line.startswith("## "):
                    if body:
                        chunks.append({"src": fn, "title": cur or title, "text": " ".join(body)})
                    cur, body = f"{title} — {line[3:].strip()}", []
                elif line.strip():
                    body.append(line.strip())
            if body:
                chunks.append({"src": fn, "title": cur or title, "text": " ".join(body)})
    # a long file without ## headings is split into its bullet lines so one answer stays focused
    out = []
    for c in chunks:
        parts = [p.strip() for p in re.split(r"\s(?=- \*\*|- |\d\. )", c["text"]) if p.strip()]
        if len(parts) > 3:
            out += [{**c, "text": p} for p in parts]
            out.append(c)
        else:
            out.append(c)
    for c in out:
        c["tok"] = norm_tokens(c["title"] + " " + c["text"])
    _CACHE["chunks"] = out
    return out


def search(question, extra=None, k=3):
    """BM25 over the kb chunks (+ optional extra chunks: [{"src","title","text"}]). -> [(score, chunk)]"""
    docs = list(_chunks()) + [{**e, "tok": norm_tokens(e["title"] + " " + e["text"])} for e in (extra or [])]
    q = norm_tokens(question)
    if not docs or not q:
        return []
    n = len(docs)
    avg = sum(len(d["tok"]) for d in docs) / n
    df = {}
    for d in docs:
        for w in set(d["tok"]):
            df[w] = df.get(w, 0) + 1
    scored = []
    for d in docs:
        tf = {}
        for w in d["tok"]:
            tf[w] = tf.get(w, 0) + 1
        s = 0.0
        for w in set(q):
            if w in tf:
                idf = math.log(1 + (n - df[w] + 0.5) / (df[w] + 0.5))
                s += idf * tf[w] * 2.2 / (tf[w] + 1.2 * (0.25 + 0.75 * len(d["tok"]) / avg))
        if s > 0:
            scored.append((s, d))
    scored.sort(key=lambda x: -x[0])
    return scored[:k]


MIN_SCORE = 2.0


def scan_chunks(scan):
    """Evidence stored for one scan as retrievable passages (only what the scan record really contains)."""
    out, sid = [], scan.get("id")
    for w in (scan.get("summary") or [])[:12]:
        out.append({"src": f"scan#{sid}", "title": f"فحص #{sid} — {w.get('layer')}", "text": f"{w.get('layer')}: {w.get('text')}"})
    for e in (scan.get("evidence") or [])[:20]:
        out.append({"src": f"scan#{sid}", "title": f"فحص #{sid} — دليل {e.get('type')}", "text": e.get("description") or ""})
    return out


def ask(question, scan=None):
    q = (question or "").strip()[:500]
    if not q:
        return {"engine": "-", "text": "اكتب سؤالًا.", "sources": [], "found": False}
    hits = []
    for h in search(q, scan_chunks(scan) if scan else None, k=8):
        if h[0] < MIN_SCORE or any(h[1]["text"] in x[1]["text"] or x[1]["text"] in h[1]["text"] for x in hits):
            continue                      # drop weak hits and a whole section that merely repeats one of its own bullets
        hits.append(h)
        if len(hits) == 3:
            break
    if not hits:
        return {"engine": "RAG (BM25)", "found": False, "sources": [],
                "text": "لا أملك معلومة موثوقة عن هذا السؤال في قاعدة المعرفة أو في أدلة الفحص. حاول صياغة السؤال بكلمات مثل: "
                        "الأحكام، SPF، تقليد الدومين، الملفات، ماذا أفعل بعد الضغط على رابط."}
    text = "\n\n".join(f"• {h[1]['text']}" for h in hits)
    return {"engine": "RAG (BM25) — إجابة مبنية على مقاطع مسترجعة فقط", "found": True, "text": text,
            "sources": [{"title": h[1]["title"], "src": h[1]["src"], "score": round(h[0], 2)} for h in hits]}
