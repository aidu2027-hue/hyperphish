"""Extract page features (v2 + extra static indicators) from nyuuzyou/phishing-snapshots shards.
usage: python extract_hf_pages.py <shard_idx_start> <shard_idx_end>   (downloads each shard, keeps features only, deletes the shard)
Selection (documented in docs/MODELS.md): max 1 page per registered domain (the one with the most form/input content),
html >= 1500 bytes, parseable. Raw html is not kept."""
import sys, os, json, re, hashlib, subprocess
sys.path.insert(0, "/home/claude/hyperphish")
import pyarrow.parquet as pq, tldextract
from bs4 import BeautifulSoup
from hyper.analysis import page_features as P
ext = tldextract.TLDExtract(suffix_list_urls=())
def reg_of(h):
    return ext(h).registered_domain or h
OUT = "/home/claude/proj2/ml/data/raw/hfpages"
COLS = ["id", "domain", "url", "final_url", "html", "html_length", "has_password_field", "input_count", "form_count", "external_script_urls", "form_actions", "http_status", "scan_timestamp"]
def run(i):
    fn = f"{OUT}/s{i:05d}.parquet"
    if not os.path.exists(fn):
        subprocess.run(["curl", "-sL", "-o", fn, f"https://huggingface.co/datasets/nyuuzyou/phishing-snapshots/resolve/main/data/train-{i:05d}-of-00028.parquet"], check=True)
    pf = pq.ParquetFile(fn); best = {}
    for b in pf.iter_batches(batch_size=200, columns=COLS):
        for r in b.to_pylist():
            h = r["html"] or ""
            if len(h) < 1500: continue
            dom = reg_of((r["domain"] or "").lower())
            score = (r["input_count"] or 0) + 5 * int(bool(r["has_password_field"])) + 2 * (r["form_count"] or 0)
            if dom not in best or score > best[dom][0]:
                best[dom] = (score, r)
    n = 0
    with open(f"{OUT}/feat_{i:05d}.jsonl", "w") as w:
        for dom, (s, r) in best.items():
            h = r["html"][:400000]
            page_url = r["final_url"] if (r["final_url"] and str(r["final_url"]).startswith("http")) else (r["url"] if (r["url"] and str(r["url"]).startswith("http")) else f"http://{r['domain']}/")
            try:
                soup = BeautifulSoup(h, "lxml") if True else None
                f = P.extract_static(soup, h, page_url, reg_of)
            except Exception as e:
                continue
            f.pop("info", None); ind = f.pop("indicators", [])
            sig = hashlib.md5((json.dumps(sorted((r["external_script_urls"] or [])[:8])) + json.dumps(sorted((r["form_actions"] or [])[:4])) + str(len(h) // 300)).encode()).hexdigest()[:12]
            w.write(json.dumps({"id": r["id"], "domain": dom, "page_url": page_url, "ts": r["scan_timestamp"], "kit": sig, "label": 1, "group": "hf_snapshots",
                                "html_len": r["html_length"], "features": f}) + "\n"); n += 1
    os.remove(fn)
    print("shard", i, "domains", len(best), "written", n, flush=True)
if __name__ == "__main__":
    for i in range(int(sys.argv[1]), int(sys.argv[2])): run(i)
