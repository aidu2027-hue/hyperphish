"""URL model v4 candidate (v3 + fresh phishing + long-tail legit homepages; see ml/train_url_v4 notes in docs/MODELS.md).

URL model v3 — fixes the false positives that v2 gives on real, well-known sites (login pages of big brands, banks, telecoms).

Root causes measured on ml/eval/legit_urls.txt (201 real legit URLs held out of training):
  * the char n-gram model learned "login / signin / secure / account" = phishing: training legit data was almost only home pages
    (PhiUSIIL home pages, sitemaps, GitHub pages), so legit *authentication* pages never appeared on the negative side;
  * the model had no notion of WHO owns the domain: reputation lived only in a hard rule on the top 1,000 domains.
Fix (data + features, not thresholds):
  * new features: rep_log_rank (log10 Tranco rank of the registered domain, 6 = unknown or multi-tenant host) and is_multi_tenant;
  * multi-tenant hosts (anyone can publish: sites.google.com, forms.gle, *.sharepoint.com ...) = static list + hosts learnt from the
    TRAINING phishing (>=3 distinct tenants) -> they never inherit the owner's reputation;
  * added legit data: real URLs from Tranco sites + authentication/account/support paths on Tranco domains (non multi-tenant) and on
    ordinary legit sites. Held-out evaluation sets (hand-written, never used for training; their domains are removed from training).
Run: python ml/train_url_v3.py   -> ml/models/url/v3 (candidate; deployed only if ml/eval_url_v3 gates pass)
"""
import json, math, os, re, sys, time, zipfile, random
import numpy as np, pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold

ML = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ML)
try:
    import _loss  # noqa
except ImportError:
    import sklearn._loss._loss as _l
    sys.modules["_loss"] = _l
import pipeline as P
import train_url_v2 as T2
from train_content import export_trees

EXT = os.environ.get("EXT_DIR", os.path.join(ML, "data", "raw", "external"))
OUT = os.environ.get("URL_OUT", os.path.join(ML, "models", "url", "v4_candidate"))
SEED = 42
N_RANK = 100000
TEMPLATES = ["https://www.{d}/login", "https://{d}/login", "https://www.{d}/signin", "https://accounts.{d}/login",
             "https://login.{d}/", "https://secure.{d}/login", "https://my.{d}/account", "https://www.{d}/account/login?redirect=%2Fhome",
             "https://www.{d}/customer/login", "https://support.{d}/hc/en-us", "https://www.{d}/en/help", "https://mail.{d}/",
             "https://www.{d}/user/login", "https://online.{d}/login", "https://www.{d}/webmail", "https://www.{d}/",
             "https://id.{d}/signin?continue=https%3A%2F%2Fwww.{d}%2F", "https://www.{d}/ar/login", "https://www.{d}/secure/verify",
             "https://app.{d}/dashboard", "https://www.{d}/en/personal/online-banking/login", "https://www.{d}/track?id=1234567890"]


def reg_of(find, url):
    m = re.match(r"\w+://([^/:?#]+)", url)
    return find((m.group(1) if m else url).lower())[0]


def main():
    t0 = time.time()
    find, _ = P.make_domain_finder()
    rng = random.Random(SEED)
    # ---- reputation tables
    z = zipfile.ZipFile(os.path.join(EXT, "tranco_top-1m.csv.zip"))
    tr = pd.read_csv(z.open([n for n in z.namelist() if n.endswith(".csv")][0]), header=None, names=["rank", "domain"], nrows=N_RANK + 20000)
    tr["reg"] = tr.domain.map(lambda d: find(str(d).lower())[0])
    ranked = list(dict.fromkeys(tr.reg))[:N_RANK]
    rank = {d: i + 1 for i, d in enumerate(ranked)}

    # ---- held-out evaluation sets (their domains are excluded from every training row)
    ev_l = [u.strip() for u in open(os.path.join(ML, "eval", "legit_urls.txt"), encoding="utf-8") if u.strip()]
    ev_p = [u.strip() for u in open(os.path.join(ML, "eval", "phish_urls.txt"), encoding="utf-8") if u.strip()]
    ev_doms = {reg_of(find, u) for u in ev_l + ev_p}

    # ---- base data (same split as v2)
    v1 = pd.read_csv(P.URL_DATASET_CSV)
    add = pd.read_csv(os.path.join(ML, "data", "processed", "url_additions_v2.csv"))
    cols = ["url", "reg_domain", "label", "source", "split"]
    data = pd.concat([v1[cols], add[cols]], ignore_index=True)
    data["key"] = data.url.map(P.normalize_for_text).str.rstrip("/")
    data = data.drop_duplicates("key").reset_index(drop=True)
    test_regs = set(data.loc[data.split == "test", "reg_domain"])
    data = data[~((data.split == "train") & data.reg_domain.isin(test_regs))].reset_index(drop=True)

    # ---- multi-tenant hosts learnt from TRAIN phishing only: a parent host with >=3 distinct phishing child hosts
    ph = data[(data.split == "train") & (data.label == 1)]
    hosts = ph.url.str.extract(r"://([^/:?#]+)")[0].str.lower().dropna()
    parent = {}
    for h in hosts.unique():
        parts = h.split(".")
        if len(parts) >= 3:
            parent.setdefault(".".join(parts[1:]), set()).add(h)
    ugc = {p for p, c in parent.items() if len(c) >= 3 and not (rank.get(find(p)[0], 10**9) <= 300 and p == find(p)[0])}
    ugc -= ev_doms
    print("learnt multi-tenant hosts:", len(ugc), sorted(ugc)[:25], flush=True)
    P.set_reputation(rank, ugc)

    # ---- added legit data
    add_rows = []
    tlf = os.path.join(EXT, "tranco_legit_urls.jsonl")
    tl = [json.loads(l) for l in open(tlf, encoding="utf-8")] if os.path.exists(tlf) else []
    print("tranco_legit_urls.jsonl rows:", len(tl), flush=True)
    for r in tl:
        d = reg_of(find, r["url"])
        if d and d not in ev_doms:
            add_rows.append((r["url"], d, 0, "legit_tranco_real"))
    ranked_ok = [d for d in ranked[:30000] if d not in ev_doms and not P._is_user_content(d, d)]
    for d in ranked_ok:
        for t in rng.sample(TEMPLATES, 2):
            add_rows.append((t.format(d=d), d, 0, "legit_tranco_auth"))
    small = data[(data.label == 0) & data.source.isin(["legit_phiusiil_home", "legit_sitemap"])].reg_domain.drop_duplicates()
    small = [d for d in small if d not in ev_doms and d not in rank]
    for d in rng.sample(small, min(4000, len(small))):
        add_rows.append((rng.choice(TEMPLATES).format(d=d), d, 0, "legit_small_auth"))
    # ---- 2026-12-12 additions: fresh phishing (Phishing.Database feed) and long-tail legit homepages (Tranco ranks 30k-600k)
    from urllib.parse import urlparse
    FR = os.path.join(ML, "data", "raw", "fresh")
    known = set(data.reg_domain) | ev_doms
    def reg2(h):
        p = h.split("."); return ".".join(p[-2:]) if len(p) >= 2 else h
    cand, cnt = [], {}
    pool = []
    for u in open(os.path.join(FR, "pdb_2026-12-12.txt"), encoding="utf-8", errors="ignore"):
        u = u.strip()
        if not u.startswith(("http://", "https://")):
            continue
        h = (urlparse(u).hostname or "").lower()
        if h and reg2(h) not in known and h not in known:
            pool.append((u, reg2(h)))
    random.Random(7).shuffle(pool)               # SAME shuffle + cap as the v3 external test, so PT-test below is the very set v3 was measured on
    pt_test, pt_doms = [], set()
    for u, d in pool:
        if cnt.get(d, 0) >= 2:
            continue
        cnt[d] = cnt.get(d, 0) + 1; pt_test.append(u); pt_doms.add(d)
        if len(pt_test) >= 3000:
            break
    rest = [(u, d) for u, d in pool if d not in pt_doms]
    cnt2, fresh_ph = {}, []
    for u, d in rest:
        if cnt2.get(d, 0) >= 2:
            continue
        cnt2[d] = cnt2.get(d, 0) + 1; fresh_ph.append((u, d))
        if len(fresh_ph) >= 14000:
            break
    for u, d in fresh_ph:
        add_rows.append((u, d, 1, "phish_pdb_fresh"))
    trz = zipfile.ZipFile(os.path.join(EXT, "tranco_top-1m.csv.zip"))
    allr = [l.decode().strip().split(",") for l in trz.open([n for n in trz.namelist() if n.endswith(".csv")][0])]
    tail = [d for rk, d in allr[100000:300000] if d.lower() not in known]
    random.Random(3).shuffle(tail)                # SAME shuffle as the v3 external test: first 3000 are LT-test (never trained on)
    lt_test = tail[:3000]; lt_set = set(lt_test)
    tail_all = [d for rk, d in allr[30000:600000] if d.lower() not in known and d not in lt_set and not P._is_user_content(d, d)]
    random.Random(5).shuffle(tail_all)
    for d in tail_all[:30000]:
        add_rows.append((rng.choice(["https://{d}/", "https://www.{d}/", "http://{d}/"]).format(d=d), reg2(d), 0, "legit_tranco_tail"))
    ev_doms |= pt_doms | {reg2(d) for d in lt_test} | lt_set
    print(f"fresh phishing train {len(fresh_ph)} | PT-test {len(pt_test)} | long-tail legit train {min(30000, len(tail_all))} | LT-test {len(lt_test)}", flush=True)
    A = pd.DataFrame(add_rows, columns=["url", "reg_domain", "label", "source"])
    A["split"] = np.where(A.reg_domain.map(P._domain_is_test), "test", "train")
    A["key"] = A.url.map(P.normalize_for_text).str.rstrip("/")
    A = A[~A.key.isin(set(data.key))].drop_duplicates("key")
    data = pd.concat([data, A], ignore_index=True)
    data = data[~((data.split == "train") & data.reg_domain.isin(set(data.loc[data.split == "test", "reg_domain"])))]
    data = data[~data.reg_domain.isin(ev_doms)].reset_index(drop=True)
    tr_, te_ = data[data.split == "train"].reset_index(drop=True), data[data.split == "test"].reset_index(drop=True)
    print(f"train {len(tr_)} (phish {tr_.label.sum()}) | test {len(te_)} (phish {te_.label.sum()})", flush=True)
    print(tr_.groupby(["source", "label"]).size().to_string(), flush=True)

    meta1 = json.load(open(os.path.join(P.ML_DIR, "models", "url", "v2", "metadata.json")))
    LEX = meta1["lexical_features"] + ["rep_log_rank", "is_multi_tenant"]
    T2.LEX = LEX
    Xtr, Ttr = T2.featurize(tr_, find)
    Xte, Tte = T2.featurize(te_, find)
    ytr, yte = tr_.label.values, te_.label.values
    print(f"features done {(time.time()-t0)/60:.1f} min", flush=True)

    ri, mi = LEX.index("rep_log_rank"), LEX.index("is_multi_tenant")
    mono = [0] * len(LEX)
    mono[ri] = 1            # better reputation (smaller log-rank) can never raise the phishing score
    mono[mi] = 1

    def fit_lex(X, y):
        return HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, max_leaf_nodes=31, monotonic_cst=mono,
                                              random_state=SEED).fit(X, y)

    def ext(X):
        return X[:, [ri, mi]]
    oof = np.zeros((len(tr_), 2))
    for k, (a, b) in enumerate(StratifiedGroupKFold(4, shuffle=True, random_state=SEED).split(Xtr, ytr, tr_.reg_domain)):
        v, c = T2.fit_char(Ttr[a], ytr[a])
        oof[b, 0] = c.predict_proba(v.transform(Ttr[b]))[:, 1]
        oof[b, 1] = fit_lex(Xtr[a], ytr[a]).predict_proba(Xtr[b])[:, 1]
        print(f"  fold {k+1}/4 ({(time.time()-t0)/60:.1f} min)", flush=True)
    stack = LogisticRegression(max_iter=1000).fit(np.c_[oof, ext(Xtr)], ytr)
    raw_oof = stack.predict_proba(np.c_[oof, ext(Xtr)])[:, 1]
    # calibration + thresholds on the ORIGINAL sources only: the 45k easy "famous domain" negatives I added would otherwise make
    # the 2 % FPR target meaningless for ordinary (unranked) sites, which is where false alarms really matter.
    orig = ~tr_.source.isin(["legit_tranco_auth", "legit_tranco_real", "legit_small_auth"]).values   # fresh phishing + long-tail legit homepages are realistic, so they DO set the thresholds
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0).fit(raw_oof[orig], ytr[orig])
    cal_oof = iso.predict(raw_oof)
    t_ph = P._threshold_for_fpr(ytr[orig], cal_oof[orig], P.TARGET_FPR)
    t_lg = P._threshold_for_miss(ytr[orig], cal_oof[orig], P.TARGET_MISS)
    vec, char = T2.fit_char(Ttr, ytr)
    lex = fit_lex(Xtr, ytr)

    def prob_of(X, T):
        p = np.c_[char.predict_proba(vec.transform(T))[:, 1], lex.predict_proba(X)[:, 1]]
        return iso.predict(stack.predict_proba(np.c_[p, ext(X)])[:, 1])
    pte = prob_of(Xte, Tte)
    report = {"all test rows": T2.metrics(yte, pte, t_ph)}
    for s in sorted(te_.source.unique()):
        m = (te_.source == s).values
        if te_.label[m].nunique() == 1:
            lab = int(te_.label[m].iloc[0])
            report[s] = {"n": int(m.sum()), "flagged_phishing": round(float((pte[m] >= t_ph).mean()), 4),
                         "decided_legit": round(float((pte[m] < t_lg).mean()), 4), "label": lab}
    # hand-written held-out sets
    def eval_list(urls, lab):
        d = pd.DataFrame({"url": urls})
        X, Tt = T2.featurize(d, find)
        p = prob_of(X, Tt)
        return p
    pl, pp = eval_list(ev_l, 0), eval_list(ev_p, 1)
    report["held-out real legit URLs (201)"] = {"phishing": int((pl >= t_ph).sum()), "unknown": int(((pl >= t_lg) & (pl < t_ph)).sum()),
                                                 "legit": int((pl < t_lg).sum())}
    report["held-out phishing URLs (%d)" % len(ev_p)] = {"phishing": int((pp >= t_ph).sum()), "unknown": int(((pp >= t_lg) & (pp < t_ph)).sum()),
                                                          "legit": int((pp < t_lg).sum())}
    pt_p, lt_p = eval_list(pt_test, 1), eval_list([f"https://{d}/" for d in lt_test], 0)
    n1, n2 = len(pt_test), len(lt_test)
    report["EXTERNAL fresh phishing, unseen domains (%d)" % n1] = {"phishing": round(float((pt_p >= t_ph).mean()), 4), "unknown": round(float(((pt_p >= t_lg) & (pt_p < t_ph)).mean()), 4), "legit": round(float((pt_p < t_lg).mean()), 4)}
    report["EXTERNAL long-tail legit homepages, unseen domains (%d)" % n2] = {"phishing": round(float((lt_p >= t_ph).mean()), 4), "unknown": round(float(((lt_p >= t_lg) & (lt_p < t_ph)).mean()), 4), "legit": round(float((lt_p < t_lg).mean()), 4)}
    for u, p in zip(ev_l, pl):
        if p >= t_lg:
            print("  LEGIT flagged/unknown", round(float(p), 3), u)
    for u, p in zip(ev_p, pp):
        if p < t_ph:
            print("  PHISH missed", round(float(p), 3), u)
    print(json.dumps(report, indent=1), flush=True)

    os.makedirs(OUT, exist_ok=True)
    port = {"char": {"terms": vec.get_feature_names_out().tolist(), "idf": np.round(vec.idf_, 6).tolist(),
                     "coef": np.round(char.coef_[0], 6).tolist(), "intercept": float(char.intercept_[0])},
            "lex": export_trees(lex, LEX), "stack": {"coef": stack.coef_[0].tolist(), "intercept": float(stack.intercept_[0])},
            "calibration": {"x": iso.X_thresholds_.tolist(), "y": iso.y_thresholds_.tolist()}}
    json.dump(port, open(os.path.join(OUT, "model_portable.json"), "w"), separators=(",", ":"))
    legit_tr = tr_[tr_.label == 0].sample(3000, random_state=SEED)
    med = pd.DataFrame([P.lexical_features(u, find) for u in legit_tr.url])[LEX].median().to_dict()
    json.dump({k: float(v) for k, v in med.items()}, open(os.path.join(OUT, "legit_median.json"), "w"), indent=1)
    open(os.path.join(OUT, "tranco_rank.txt"), "w", encoding="utf-8").write("\n".join(ranked) + "\n")
    open(os.path.join(OUT, "ugc_hosts.txt"), "w", encoding="utf-8").write("\n".join(sorted(ugc)) + "\n")
    meta = {"model_version": "url-v4.0-candidate", "model": "stacking(char 3-5gram tfidf+logreg, lexical HGB with reputation features) + isotonic",
            "trained_utc": time.strftime("%Y-%m-%d %H:%M"), "lexical_features": LEX, "portable": True,
            "data": {"train": int(len(tr_)), "test": int(len(te_)), "train_by_source": tr_.source.value_counts().to_dict(),
                     "test_by_source": te_.source.value_counts().to_dict(), "multi_tenant_learnt": len(ugc)},
            "decision": {"phishing_if_p_at_least": round(t_ph, 4), "legit_if_p_below": round(t_lg, 4), "else": "unknown",
                         "target_fpr": P.TARGET_FPR, "target_miss": P.TARGET_MISS},
            "comparison": report, "reputation": {"enabled": False, "note": "reputation is now a model feature (rep_log_rank)"},
            "test_metrics": report["all test rows"]}
    json.dump(meta, open(os.path.join(OUT, "metadata.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    print(f"done {(time.time()-t0)/60:.1f} min", flush=True)


if __name__ == "__main__":
    main()
