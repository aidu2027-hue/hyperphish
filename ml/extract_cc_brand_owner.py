"""Real LEGIT login pages of major brands from Common Crawl (CC-MAIN-2026-17), via the public CDX cluster index on data.commoncrawl.org.
Features only (v2 + extra). Domain-level label = legit (the brand's own sites)."""
import sys, io, json, zlib, bisect, hashlib, re, gzip
sys.path.insert(0, "/home/claude/hyperphish")
import requests, tldextract
from warcio.archiveiterator import ArchiveIterator
from bs4 import BeautifulSoup
from hyper.analysis import page_features as P
ext = tldextract.TLDExtract(suffix_list_urls=()); reg_of = lambda h: ext(h).top_domain_under_public_suffix or h
BASE = "https://data.commoncrawl.org/"
IDX = "cc-index/collections/CC-MAIN-2026-17/indexes/"
keys = []; meta = []
for l in open("/tmp/cluster.idx", encoding="utf-8", errors="ignore"):
    p = l.rstrip("\n").split("\t")
    if len(p) == 5: keys.append(p[0].split(" ")[0]); meta.append((p[1], int(p[2]), int(p[3])))
sys.path.insert(0, "/home/claude/hyperphish")
owners = sorted({d for ds in P.BRANDS.values() for d in ds})
def surt(d):
    p = d.split("."); return ",".join(reversed(p)) + ")"
PREFIXES = []
for d in owners:
    p = d.split(".")
    PREFIXES.append(",".join(reversed(p)))        # all hosts of the owner domain, e.g. "com,google"

def block_range(pref):
    i = max(bisect.bisect_left(keys, pref) - 1, 0); j = i
    while j + 1 < len(keys) and keys[j + 1] <= pref + "~": j += 1
    return i, j
out = open("/home/claude/proj2/ml/data/raw/hfpages/cc_brand_owner.jsonl", "w"); seen = set(); n = 0
for pref in PREFIXES:
    i, j = block_range(pref)
    for b in range(i, min(j, i + 1) + 1):
        fn, off, ln = meta[b]
        try:
            r = requests.get(BASE + IDX + fn, headers={"Range": f"bytes={off}-{off+ln-1}"}, timeout=60)
            txt = zlib.decompress(r.content, 31).decode("utf-8", "ignore")
        except Exception: continue
        c = 0
        for line in txt.splitlines():
            surt = line.split(" ", 1)[0]
            if not surt.startswith(pref): continue
            try: d = json.loads(line.split(" ", 2)[2])
            except Exception: continue
            if d.get("status") != "200" or "html" not in d.get("mime", ""): continue
            u = d["url"]
            if u in seen or len(u) > 200: continue
            seen.add(u)
            try:
                rr = requests.get(BASE + d["filename"], headers={"Range": f"bytes={int(d['offset'])}-{int(d['offset'])+int(d['length'])-1}"}, timeout=60)
                for rec in ArchiveIterator(io.BytesIO(rr.content)):
                    if rec.rec_type != "response": continue
                    h = rec.content_stream().read(400000).decode("utf-8", "ignore")
                    if len(h) < 800: continue
                    if len(re.sub(r'<[^>]+>', ' ', h).split()) < 15 and '<form' not in h.lower(): continue
                    f = P.extract_static(BeautifulSoup(h, "lxml"), h, u, reg_of); f.pop("info", None); f.pop("indicators", None)
                    out.write(json.dumps({"id": hashlib.md5(u.encode()).hexdigest()[:10], "domain": reg_of(u.split("/")[2]), "page_url": u, "label": 0, "group": "cc_brand_owner", "features": f}) + "\n"); n += 1; c += 1
            except Exception as e: pass
            if c >= 10: break
print("brand login pages:", n)
