"""Legit pages from Common Crawl (CC-MAIN-2026-17): HTML responses whose registered domain is in the Tranco top-200k
(fresh list of 12 Dec 2026) and is NOT in any phishing source we hold. Max 3 pages/domain, features only (raw html not kept).
usage: python extract_cc_pages.py <warc_index> <max_pages>"""
import sys, io, json, gzip, zipfile, random, hashlib
sys.path.insert(0, "/home/claude/hyperphish")
import requests, tldextract
from warcio.archiveiterator import ArchiveIterator
from bs4 import BeautifulSoup
from hyper.analysis import page_features as P
ext = tldextract.TLDExtract(suffix_list_urls=())
reg_of = lambda h: ext(h).registered_domain or h
D = "/home/claude/proj2/ml/data"
z = zipfile.ZipFile(f"{D}/raw/external/tranco_top-1m.csv.zip")
rank = {}
for l in z.open(z.namelist()[0]):
    r, d = l.decode().strip().split(","); 
    if int(r) <= 200000: rank[d.lower()] = int(r)
bad = set()
import glob
for fn in glob.glob(f"{D}/raw/hfpages/feat_*.jsonl"):
    for l in open(fn): bad.add(json.loads(l)["domain"])
for l in open(f"{D}/raw/fresh/pdb_2026-12-12.txt", errors="ignore"):
    try: bad.add(reg_of(l.split("/")[2].lower()))
    except Exception: pass
idx, cap = int(sys.argv[1]), int(sys.argv[2])
paths = [l.strip() for l in gzip.open("/tmp/warc.paths.gz", "rt")]
random.Random(11).shuffle(paths)
url = "https://data.commoncrawl.org/" + paths[idx]
print(url, flush=True)
cnt = {}; n = 0
out = open(f"{D}/raw/hfpages/cc_{idx}.jsonl", "w")
with requests.get(url, stream=True, timeout=120) as resp:
    for rec in ArchiveIterator(resp.raw):
        if rec.rec_type != "response": continue
        u = rec.rec_headers.get_header("WARC-Target-URI") or ""
        try: host = u.split("/")[2].lower().split(":")[0]
        except Exception: continue
        d = reg_of(host)
        if d not in rank or d in bad or cnt.get(d, 0) >= 3: continue
        if "html" not in (rec.http_headers.get_header("Content-Type") or "").lower(): continue
        if rec.http_headers.get_statuscode() != "200": continue
        raw = rec.content_stream().read(400000)
        try: h = raw.decode("utf-8", "ignore")
        except Exception: continue
        if len(h) < 1500: continue
        try:
            f = P.extract_static(BeautifulSoup(h, "lxml"), h, u, reg_of)
        except Exception: continue
        f.pop("info", None); f.pop("indicators", None)
        cnt[d] = cnt.get(d, 0) + 1; n += 1
        out.write(json.dumps({"id": hashlib.md5(u.encode()).hexdigest()[:10], "domain": d, "page_url": u, "ts": "2026-04", "kit": "", "label": 0, "group": "cc_tranco200k", "rank": rank[d], "html_len": len(h), "features": f}) + "\n")
        if n >= cap: break
print("pages", n, "domains", len(cnt))
