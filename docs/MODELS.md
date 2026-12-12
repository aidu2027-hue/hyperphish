# Models: what is deployed and how it was measured (Dec 2026)

All numbers below come from files in the repo (`ml/models/*/metadata.json`, `ml/eval/*`) or from scripts we ran; none are estimated. "In-distribution" means a test split of the same dataset as training and is **optimistic**; "independent" means pages/URLs collected separately and never used for training.

| Model | Deployed | Test set | ROC-AUC | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|
| URL v3 | yes | 42,139 URLs, same sources as training (test split) | 0.979 | 0.970 | 0.774 | 0.861 | 1.4% |
| URL v3, held-out sets | yes | 201 real legit + 64 phishing URLs | n/a | 55/64 phishing found | 86% | n/a | 9/201 legit called phishing (4.5%), 13 unknown |
| Content v1 ("robust") | yes | 8,605 PhiUSIIL pages, in-distribution | 0.996 | 0.979 | 0.982 | 0.980 | 4.4% |
| Content v1 on **independent** pages (955 fetched by us) | yes | 857 legit + 98 phishing | 0.842 | – | 0.857 | – | 24.4% at 0.5 |
| Deployed fusion (URL+content, conformal) on the same independent pages | replaced | same | 0.933 | – | 0.52 at 2% FPR | – | 3.7% (decisions) |
| **Page stacker v1** (URL + content + 51 page features) | yes | same 955 pages, domain-grouped 5x5-fold CV | **0.973** | 0.81 | 0.79 | 0.80 | 2.1% at the operating point |
| **Page content-only stacker** (no URL information) | yes | same | 0.965 | 0.78 | 0.64 | 0.71 | 2.1% at the operating point |
| Email v1 | yes | 3,895 messages, in-distribution | 0.996 | 0.965 | 0.961 | 0.963 | 2.1% at 0.5 |
| Email v1, cross-source corpora | yes | 14,492 messages from other sources | 0.991 | 0.994 | 0.872 | 0.929 | 1.4% at 0.5 |
| Intent | **rules only** | 86 hand-labelled phishing pages | n/a | credential 97%, crypto 100%, scam 100%, banking 50%, malware 100% | credential 70%, crypto 61%, scam 50%, banking 67%, malware 50% | n/a | see below |

Notes
- Page stacker precision/recall/F1 are computed from the out-of-fold operating-point counts (77/98 phishing found, 18/857 legit called phishing). Cross-validation estimates generalisation but the final model is fitted on the same 955 pages; only 98 are phishing, so intervals are wide (bootstrap on domains: AUC +0.013…+0.065 over the old fusion).
- Content v1 is far weaker on our independent pages than on PhiUSIIL (AUC 0.84 vs 0.996): PhiUSIIL pages differ from what we collect. This is why the stacker, trained on our independent pages, was needed.
- Intent: a trained text model exists only as a candidate (`ml/models/intent/_candidate_v1`, 56 labelled pages, CV macro-F1 0.49) and is **not deployed**: 86 labelled pages (credential 50, crypto 23, scam 6, malware 4, banking 3) are not enough. The deployed rules were refined while looking at these 86 pages, so their 65% primary accuracy is optimistic. Rules label 177 of 857 independent legit pages before the verdict gate; in production intent is hidden for "Safe" verdicts. Blocker: more hand-labelled phishing pages per class; collecting them needs network access to fetch pages, which the development sandbox does not have.
- Email v2 and Content v3 were trained and **rejected** by the quality gates (`ml/reports/quality_gate.txt`): cross-source AUC 0.885 for email v2 vs 0.991 for v1; content v3 failed on test size (9 phishing pages) and AUC 0.935.


## Update 12 Dec 2026

**URL v3 on fresh external phishing** (3,000 URLs from the public Phishing.Database feed pulled on the test day, at most 2 per registered
domain, domains not present in any training or test file of v1/v2/v3): called phishing 80.7%, unknown 16.5%, called legit 2.7%.
Noisy labels (an automatic feed) and no matching fresh legit set could be collected (Tranco and other legit sources are not reachable from the
build environment), so FPR was not re-measured; it stays as in the table above. No retraining was done: adding phishing without legit data of the
same freshness would only skew the model. This is the documented blocker.

**Intent: three one-vs-rest models** (`ml/train_intent_ovr.py`, 86 labelled phishing pages, 72 domains, domain-grouped CV, 5 repeats; labels by one
reviewer, rules were tuned on the same pages, so rule numbers are optimistic):

| Model | positives | ROC-AUC | precision | recall | F1 | rules F1 | deployed |
|---|---|---|---|---|---|---|---|
| credential_theft | 50 | 0.956 | 0.80 | 0.98 | 0.88 | 0.80 | yes |
| financial_theft (crypto + banking) | 26 | 0.951 | 0.79 | 0.88 | 0.83 | 0.67 | yes |
| malware_scam (malware + other scam) | 10 | 0.952 | 0.67 | 0.78 | 0.71 | 0.37 | **no** (10 positives < 15, precision < 0.75) |

They separate the goal among phishing pages; they were not trained on legitimate pages, so they are shown only when the verdict is not Safe.
When no deployed model reaches its threshold and no rule fires, intent is reported as insufficient evidence (unknown).

## Update 12 Dec 2026 (b): URL model v4 (deployed, replaces v3)

Why: a fresh test showed v3 was weak on unseen long-tail legitimate homepages (6.3% called phishing, only 48.6% called legit) while being perfect on the synthetic `/login` template it was trained on.

Training additions (train_url_v4.py, same method as v3): 11,067 fresh phishing URLs from Phishing.Database (feed pulled 12 Dec 2026, registered domains absent from every older set, max 2 per domain) and 23,366 homepages of long-tail Tranco domains (ranks 30k-600k, fresh list of 12 Dec 2026). Thresholds are set on realistic data only (not on the synthetic templates).

Independent tests (domains never seen in training, splits by registered domain; the two 3,000-URL sets were removed before training):

| Test | v3 | v4 |
|---|---|---|
| fresh phishing, 3,000 URLs: called phishing / unknown / legit | 80.7% / 16.5% / 2.7% | **88.2% / 10.4% / 1.4%** |
| long-tail legit homepages, 3,000 URLs: phishing / unknown / legit | 6.3% / 45.1% / 48.6% | **0.9% / 5.1% / 94.0%** |
| hand-reviewed held-out: 64 phishing found | 55 | 57 |
| hand-reviewed held-out: 201 legit called phishing | 9 | 10 |
| internal test split ROC-AUC | 0.979 | 0.982 |

Caveats: the long-tail legit test uses homepages (same shape as the added training data, different domains), so it is easier than arbitrary legit URLs with deep paths. The held-out legit false-phishing rate did not improve (9 vs 10 of 201, same within noise). The page stacker was retrained on v4 scores with the same data and the same quality gate: ROC-AUC 0.9709 (v3-based: 0.9729), i.e. unchanged within noise.
