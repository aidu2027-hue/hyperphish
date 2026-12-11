# Page content stacker v1

Combines the URL-model score, the content-v1 score and the 51 page features (`hyper/analysis/page_features.py`) with a small logistic regression
(`ml/train_page_stacker.py`, model in `ml/models/content/stacker_v1/`). Used by `scanner.py` when the model file exists and all inputs are present; otherwise the previous
fusion (`content_model.fuse`) is used.

**Evaluation** (955 pages fetched live, 649 domains, 98 phishing; 5x repeated 5-fold CV grouped by registered domain; thresholds from out-of-fold scores):
| | deployed fusion | stacker |
|---|---|---|
| ROC-AUC | 0.933 | 0.973 |
| recall at 2% false positives | 52% | 79% |
| verified-by-hand phishing only, recall at 2% FP | 32% | 73% |
| legit pages called phishing (operating point) | 3.7% | 2.1% |
| phishing called legit | 11.2% | 5.1% |

Bootstrap (resampling domains) 95% interval of the difference: AUC +0.013…+0.065, recall@2% +10…+44 points. Ablations and regularisation sensitivity are in `metadata.json`.

**Limits:** only 98 phishing pages from public feeds (wide intervals); the final model is trained on the same pages the numbers come from (cross-validation estimates generalisation, it is not a separate test set);
legit pages come from a few collection sources; the URL-model score may be optimistic where URL v3's training data overlapped these domains; thresholds are operating points, not conformal guarantees (`alpha` is None in the UI).
Remaining false "phishing" calls in evaluation: login pages 6/73, hosted pages 4/140, brand homes 3/47, others 5/576.
