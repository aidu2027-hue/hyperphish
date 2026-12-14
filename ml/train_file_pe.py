"""Train the Windows-PE malware model (pe_v1) from EMBER2024 feature records (https://huggingface.co/datasets/joyce8/EMBER2024, Apache-2.0).

EMBER2024 ships extracted FEATURES (no binaries), so nothing malicious is downloaded or executed. Records are time-ordered weekly files:
  train      : weeks 0 and 1   (2024-09-22 .. 2024-10-05)
  validation : week 2          (2024-10-06 .. 2024-10-12)  - used only to pick the decision thresholds
  test       : week 9          (2024-11-24 .. 2024-11-30)  - never used for any fitting or threshold choice
Rows are de-duplicated by sha256 across all splits. The featurizer is hyper/analysis/pe_ml.py (shared with the serving code).
Usage: python train_file_pe.py Win32_test.zip OUT_DIR [rows_per_week]
"""
import json
import os
import sys
import zipfile

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from hyper.analysis import pe_ml  # noqa: E402

SPLITS = {"train": [0, 1], "val": [2], "test": [9]}
KEEP = ("sha256", "label", "family", "first_submission_date")


def read_week(z, idx, n):
    rows = []
    with z.open(z.infolist()[idx]) as f:
        for _ in range(n):
            line = f.readline()
            if not line:
                break
            r = json.loads(line)
            try:
                s = pe_ml.summary_from_ember(r)
                x = pe_ml.vectorize(s)
            except (KeyError, TypeError, ValueError):
                continue
            rows.append(({k: r.get(k) for k in KEEP}, x))
    return rows


def dense(rows, width):
    X = np.zeros((len(rows), width), dtype=np.float32)
    for i, (_, x) in enumerate(rows):
        for j, v in x.items():
            X[i, j] = v
    return X


def export(clf, width):
    f, t, l, r, v, roots = [], [], [], [], [], []
    for pred in clf._predictors:
        nodes = pred[0].nodes
        base = len(f)
        roots.append(base)
        for nd in nodes:
            if nd["is_leaf"]:
                f.append(-1); t.append(0.0); l.append(-1); r.append(-1); v.append(round(float(nd["value"]), 6))
            else:
                f.append(int(nd["feature_idx"])); t.append(float(nd["num_threshold"]))
                l.append(base + int(nd["left"])); r.append(base + int(nd["right"])); v.append(0.0)
    return {"baseline": float(np.ravel(clf._baseline_prediction)[0]), "roots": roots, "ends": roots[1:] + [len(f)], "f": f, "t": [round(x, 6) for x in t], "l": l, "r": r, "v": v, "m": [], "n_features": width}


def metrics(y, p, th):
    out = {"n": int(len(y)), "malware": int(y.sum()), "roc_auc": round(float(roc_auc_score(y, p)), 4), "pr_auc": round(float(average_precision_score(y, p)), 4)}
    for name, t in th.items():
        pred = p >= t
        tp, fp = int((pred & (y == 1)).sum()), int((pred & (y == 0)).sum())
        out[name] = {"threshold": round(float(t), 4), "precision": round(tp / max(1, tp + fp), 4), "recall": round(tp / max(1, y.sum()), 4),
                     "fpr": round(fp / max(1, (y == 0).sum()), 4)}
    return out


def main(zip_path, out_dir, per_week=18000):
    z = zipfile.ZipFile(zip_path)
    data, seen = {}, set()
    for split, weeks in SPLITS.items():
        rows = []
        for w in weeks:
            for meta, x in read_week(z, w, per_week):
                if meta["sha256"] in seen:
                    continue
                seen.add(meta["sha256"]); rows.append((meta, x))
        data[split] = rows
        print(split, len(rows), "malware", sum(m["label"] for m, _ in rows), flush=True)
    width = 1 + max(max(x) for rows in data.values() for _, x in rows if x)
    Xtr, ytr = dense(data["train"], width), np.array([m["label"] for m, _ in data["train"]])
    Xva, yva = dense(data["val"], width), np.array([m["label"] for m, _ in data["val"]])
    Xte, yte = dense(data["test"], width), np.array([m["label"] for m, _ in data["test"]])
    clf = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.08, max_depth=7, l2_regularization=1.0, random_state=0)
    clf.fit(Xtr, ytr)
    pva, pte = clf.predict_proba(Xva)[:, 1], clf.predict_proba(Xte)[:, 1]
    # thresholds chosen on validation only: "suspicious" = 5% false positive rate, "malicious" = 0.5%
    ben = np.sort(pva[yva == 0])
    th = {"suspicious": float(np.quantile(ben, 0.95)), "malicious": float(np.quantile(ben, 0.995))}
    rep = {"name": "pe-v1", "data": "EMBER2024 Win32 feature records (joyce8/EMBER2024, Apache-2.0); no binaries", "n_features": width,
           "splits": {k: {"rows": len(v), "malware": int(sum(m["label"] for m, _ in v))} for k, v in data.items()},
           "validation": metrics(yva, pva, th), "test_later_week": metrics(yte, pte, th)}
    fam_tr = {m["family"] for m, _ in data["train"] if m["label"] == 1 and m["family"]}
    unseen = np.array([m["label"] == 0 or (m["family"] not in fam_tr) for m, _ in data["test"]])
    rep["test_unseen_families_only"] = metrics(yte[unseen], pte[unseen], th)
    rep["limits"] = ("Trained and tested on EMBER2024 features extracted by LIEF; serving features come from a pure-python parser (hyper/analysis/pe_ml.py). "
                     "Both feed the same featurizer but small parser differences are possible; the serving path was only checked on a handful of local benign PE files. "
                     "Class mix, time window (Sep-Nov 2024) and the VirusTotal-based labels of EMBER2024 shape every number above.")
    os.makedirs(out_dir, exist_ok=True)
    json.dump(export(clf, width), open(os.path.join(out_dir, "model.json"), "w"))
    json.dump(rep, open(os.path.join(out_dir, "metadata.json"), "w"), indent=1)
    print(json.dumps(rep, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 18000)
