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

## Update 12 Dec 2026 (c): content-v3 (page content model), static HTML analysis

Data (old + new, features only, raw HTML not kept): old pages.jsonl 4,340 (1,135+1,071+366+... legit, 99 phishing) + **HuggingFace `nyuuzyou/phishing-snapshots`** (CC0, 136k phishing/malware snapshots Jul-Aug 2024; 22,522 domains, 1 page per domain) + **Common Crawl CC-MAIN-2026-17** legit pages from 3 WARC files (9,664 pages; only registered domains in the Tranco top 200k and in none of our phishing sources, max 3 per domain).
Cleaning: HF pages kept only with positive evidence of credential capture or kit behaviour (password/login form, external form action, brand mismatch, obfuscation, hidden iframe, redirect...) -> 15,895 of 22,522; near-duplicate kits capped at 15 pages each -> 14,503; blank/parked legit pages removed; exact duplicate feature vectors removed; any domain with both labels removed; all domains of the independent test set removed. Pool: 22,701 pages (11,929 legit / 10,772 phishing). Time-dependent features (`copyright_year`, `has_copyright`) are NOT used (snapshots are from 2024, legit pages from 2026).
Independent test: `pages_round2.jsonl` (955 pages fetched by us in Dec 2026, 98 phishing, 649 domains) - never in the training pool.

| Independent test (955 pages) | content-v1 (before) | content-v3 (now) |
|---|---|---|
| content score alone, ROC-AUC | 0.859 | **0.927** |
| page stacker (URL v4 + content + 51 features), domain-grouped 5x5 CV, ROC-AUC | 0.971 | **0.983** |
| stacker recall at 2% false positives | 74.5% | **80.6%** |
| stacker recall at 5% false positives | 81.6% | **88.8%** |

Caveats: pool CV (0.974) is inflated by source differences (HF phishing vs Common Crawl legit), so only the round-2 numbers count; the 955 pages are also what the stacker's weights/thresholds are fitted on (cross-validated by domain), while content-v3 itself never saw them. Phishing pages without any form/credential signal are excluded from training by design, so the model targets credential-harvesting pages. Label certainty for HF pages = feed membership + page-content evidence (no per-page human review).
Static HTML analysis (`page_features.extract_static`): 30 extra indicators (login-form structure, hidden iframes, obfuscated JS, external redirects, anchor-text mismatch...) shown in the report; no code is executed. The models use only the 49 features available for old data too.

## Update 12 Dec 2026 (d): content recipe comparison, Gmail sign-in case, sandbox service

Setup (ml/train_page_v3b.py): pool of 22,789 pages (old + HF phishing + Common Crawl legit + 92 Common Crawl pages from official brand domains); 20% of DOMAINS held out (T2, 4,558 pages), plus the 962 round-2 pages fetched by us (T1). Threshold per candidate = 2% FPR on domain-grouped OOF inside the training part only, then applied unchanged. Same data/splits for every candidate.

| Candidate | T1 round-2 AUC | T1 P / R / F1 / FPR | T2 AUC | T2 FPR | legit login pages flagged (round-2, n=141) |
|---|---|---|---|---|---|
| A: v3 recipe (no brand pages) | 0.9155 | 0.698 / 0.705 / 0.701 / 3.7% | 0.9738 | 2.6% | 7.1% |
| B: + brand-owner pages | 0.9206 | 0.676 / 0.676 / 0.676 / 4.0% | 0.9737 | 2.4% | 7.8% |
| C: + derived features | 0.9193 | 0.705 / 0.705 / 0.705 / 3.6% | 0.9737 | 2.4% | 6.4% |
| D: C + weight x3 on legit login/brand pages | 0.9255 | 0.697 / 0.724 / 0.710 / 3.9% | 0.9731 | 2.6% | 6.4% |
| E: C, shallower trees | 0.9227 | 0.702 / 0.695 / 0.699 / 3.6% | 0.9690 | 2.5% | 6.4% |
| F: logistic regression | 0.9246 | 0.677 / 0.619 / 0.647 / 3.6% | 0.9148 | 2.5% | 5.0% |

Result: no candidate is clearly better than the deployed recipe (differences are inside the noise of 105 phishing pages), so content-v3 stays deployed; nothing was replaced. Full confusion matrices (TN/FP/FN/TP) are printed by the script. Held-out official-brand pages (n=17) are flagged 59% by every candidate: 92 brand pages are too few and Common Crawl has almost no real sign-in pages of Google/PayPal/banks (robots-excluded), so this weakness is NOT fixed by data we can obtain; it is measured, not claimed solved.
Gmail (mail.google.com -> accounts.google.com sign-in): the page is a JavaScript shell (almost no HTML text), the page-only result is 37.8% = "insufficient evidence". The UI now says so explicitly (js_shell) instead of an unexplained verdict. The proper fix is scoring the rendered DOM, which needs the external sandbox service (not connected yet).
Sandbox service: `python -m hyper.sandbox.service` (token-protected HTTP API, 2 parallel analyses) + site wiring via HYPER_SANDBOX_URL/HYPER_SANDBOX_TOKEN; tested end-to-end locally (auth, refusal of internal URLs, app->service call). Not deployed to a production host: no hosting account/credentials available to me.
