# Rendered-page collection (2026-12-13)

Fixed queue `kb/collect_queue.tsv` (639 labelled URLs: 289 phishing from OpenPhish + Phishing.Database ACTIVE, one per registered domain and not in earlier datasets; 230 Tranco long-tail homepages; 120 known official login pages).
Run inside the project's own Vercel Sandbox (`aidu2027-hue`, Firecracker microVM, empty network namespace + validating egress proxy, Chromium's own sandbox on).
Each URL: plain HTML fetch and JavaScript-rendered DOM, features of both scored with the deployed content model v3 (`predict_v3`). Temporary key-protected `/collect/*` routes were used to drive it and were removed afterwards.

| | n |
|---|---|
| URLs processed | 636 of 639 |
| Pages that loaded (both static and rendered scored) | 350 (74 phishing, 276 legit) |
| Dead / refused (mostly phishing already taken down) | 216 (188 phishing, 26 tranco, 1 openphish, 1 known login) |

Phishing that loaded: OpenPhish 23 (curated feed), Phishing.Database 51 (noisy: many are compromised legitimate sites hosting a kit on a deep path).

ROC-AUC of the raw content model (no URL info) on this external set: static 0.636, rendered 0.554, max(static, rendered) 0.541, policy "rendered only for empty JS shells" 0.606.

False positives among legit pages at threshold 0.5 / 0.9 (static → rendered): Tranco long-tail 35 → 47 / 3 → 19 of 171; official login pages 42 → 65 / 8 → 37 of 108.
Phishing recall at 0.5 (static): OpenPhish 21/23 (12/23 at 0.9); Phishing.Database 11/51; overall 32/74.

Conclusions
- Scoring the rendered DOM with a model trained on static HTML increases false positives sharply and lowers AUC, so the current policy (rendered score replaces static only for empty JavaScript shells; otherwise shown only) is confirmed and kept. Max(static, rendered) is worse and was not adopted.
- The content model separates curated, kit-style phishing well (OpenPhish) but misses compromised legitimate sites; those need URL/path and threat-intel layers, not page content.
- 74 noisy positives are too few and too noisy to retrain on or to justify replacing model v3; no model was replaced.
- A real improvement needs a labelled rendered-DOM training set at scale (the stored rendered features here were not retained outside the Sandbox).
