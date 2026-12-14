"""Train the PDF malware model (pdf_v1) from EMBER2024 PDF feature records (joyce8/EMBER2024, Apache-2.0; features only, no PDFs downloaded).
Time-ordered weekly files: train = weeks 0-5, validation = week 6 (thresholds only), test = week 9 (never used for fitting). De-duplicated by sha256."""
import json
import os
import sys
import zipfile

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hyper.analysis import pdf_ml  # noqa: E402
from train_file_pe import dense, export, metrics  # noqa: E402

SPLITS = {"train": [0, 1, 2, 3, 4, 5], "val": [6], "test": [9]}


def main(zip_path, out_dir):
    z = zipfile.ZipFile(zip_path)
    names = [i.filename for i in z.infolist()]
    data, seen = {}, set()
    for split, weeks in SPLITS.items():
        rows = []
        for w in weeks:
            with z.open(z.infolist()[w]) as f:
                for line in f:
                    r = json.loads(line)
                    if r["sha256"] in seen:
                        continue
                    seen.add(r["sha256"])
                    rows.append(({"label": r["label"]}, pdf_ml.vectorize(pdf_ml.summary_from_ember(r))))
        data[split] = rows
        print(split, len(rows), sum(m["label"] for m, _ in rows), flush=True)
    width = 1 + max(max(x) for rows in data.values() for _, x in rows if x)
    Xtr, ytr = dense(data["train"], width), np.array([m["label"] for m, _ in data["train"]])
    Xva, yva = dense(data["val"], width), np.array([m["label"] for m, _ in data["val"]])
    Xte, yte = dense(data["test"], width), np.array([m["label"] for m, _ in data["test"]])
    clf = HistGradientBoostingClassifier(max_iter=250, learning_rate=0.08, max_depth=6, l2_regularization=1.0, random_state=0).fit(Xtr, ytr)
    pva, pte = clf.predict_proba(Xva)[:, 1], clf.predict_proba(Xte)[:, 1]
    ben = np.sort(pva[yva == 0])
    th = {"suspicious": float(np.quantile(ben, 0.95)), "malicious": float(np.quantile(ben, 0.995))}
    rep = {"name": "pdf-v1", "data": "EMBER2024 PDF feature records (class-balanced sample by the dataset authors); no PDF files", "weeks": names, "n_features": width,
           "splits": {k: {"rows": len(v), "malware": int(sum(m["label"] for m, _ in v))} for k, v in data.items()},
           "validation": metrics(yva, pva, th), "test_later_week": metrics(yte, pte, th),
           "limits": "Features = size, exact byte histogram, entropy and literal token counts only, so the model sees byte statistics, not the PDF object structure (JavaScript/OpenAction "
                     "parsing stays in the rule engine). EMBER2024 PDFs are sampled 50/50 benign/malicious, unlike real mail traffic, so precision in the field will be lower."}
    os.makedirs(out_dir, exist_ok=True)
    json.dump(export(clf, width), open(os.path.join(out_dir, "model.json"), "w"))
    json.dump(rep, open(os.path.join(out_dir, "metadata.json"), "w"), indent=1)
    print(json.dumps({k: rep[k] for k in ("splits", "validation", "test_later_week")}, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:3])
