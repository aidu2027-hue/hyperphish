"""Runs INSIDE the Vercel Sandbox microVM (never in the app): for every URL of a labelled queue, (1) fetch the plain HTML like the site does,
(2) run the page in the isolated browser, and store compact FEATURES of both (no raw HTML) plus the behaviour counters.
    python -I collect.py queue.tsv out.jsonl SHARD NSHARDS
Queue lines: label<TAB>url<TAB>source (label 1 = phishing, 0 = legit)."""
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from hyper.sandbox import egress, runner  # noqa: E402


def plain_fetch(url, hops=4):
    import requests
    cur = url
    for _ in range(hops + 1):
        ok, why = egress.check_url(cur)
        if not ok:
            return None, cur, "blocked: " + why
        r = requests.get(cur, timeout=12, allow_redirects=False, stream=True,
                         headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36"})
        if r.is_redirect and r.headers.get("location"):
            from urllib.parse import urljoin
            cur = urljoin(cur, r.headers["location"])
            continue
        body = r.raw.read(2_000_000, decode_content=True)
        return body.decode(r.encoding or "utf-8", "replace"), cur, ""
    return None, cur, "too many redirects"


def main(queue, out, shard, n):
    import tldextract
    from bs4 import BeautifulSoup
    from hyper.analysis import page_features as pf
    ext = tldextract.TLDExtract(suffix_list_urls=())
    reg = lambda h: ext(h).top_domain_under_public_suffix or h  # noqa: E731

    def feats(html, url):
        soup = BeautifulSoup(html, "html.parser")
        f = pf.extract_static(soup, html, url, reg)
        keys = list(pf.FEATURES) + list(pf.EXTRA_FEATURES)
        d = {k: f[k] for k in keys if k in f}
        d["indicators"] = [[s, t] for s, t in f.get("indicators", [])][:12]
        return d

    done = set()
    if os.path.exists(out):
        for line in open(out):
            try:
                done.add(json.loads(line)["url"])
            except Exception:
                pass
    rows = [l.rstrip("\n").split("\t") for l in open(queue) if l.strip()]
    fo = open(out, "a")
    for i, (label, url, src) in enumerate(rows):
        if i % n != shard or url in done:
            continue
        rec = {"label": int(label), "url": url, "src": src, "t": int(time.time())}
        try:
            html, final, why = plain_fetch(url)
            rec["static_status"] = "ok" if html else why or "empty"
            if html and len(html) > 200:
                rec["static_final"] = final
                rec["static"] = feats(html, final)
        except Exception as e:
            rec["static_status"] = "error " + type(e).__name__
        try:
            r = runner.analyze(url, timeout=int(os.environ.get("SANDBOX_TIMEOUT", "25")))
            rec["dyn_status"] = r.get("status")
            if r.get("status") == "ok":
                dom = r.get("dom_html") or ""
                rec["final_url"] = r.get("final_url")
                rec["title"] = (r.get("title") or "")[:120]
                rec["dyn"] = {"requests": len(r.get("requests", [])), "hosts": len({e["host"] for e in r.get("egress", []) if e.get("allowed")}),
                              "dialogs": len(r.get("dialogs", [])), "popups": r.get("popups", 0), "downloads": r.get("downloads", 0),
                              "redirects": len(r.get("redirects", [])), "blocked": r.get("egress_blocked", 0), "dom": r.get("dom_stats") or {},
                              "seconds": r.get("seconds")}
                if len(dom) > 200:
                    rec["rendered"] = feats(dom, r.get("final_url") or url)
            else:
                rec["dyn_reason"] = (r.get("reason") or "")[:120]
        except Exception as e:
            rec["dyn_status"] = "error " + type(e).__name__
        fo.write(json.dumps(rec, ensure_ascii=False) + "\n")
        fo.flush()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
