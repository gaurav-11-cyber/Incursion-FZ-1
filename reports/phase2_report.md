# Phase 2 report: phishing classifier

Created 2026-12-07T20:17:40+00:00 · seed 42 · runtime 10.1 s

**URL data:** REAL (PhishTank snapshot + Tranco domains)
**Text data:** SYNTHETIC wording corpus (optimistic: far easier than real mail)
**Rows:** {'train': 19310, 'val': 4138, 'test': 4138}

All numbers below are on OUR held-out test split (domain-grouped, never used for tuning). They are NOT the
organisers' official numbers. Thresholds, model choice and weights were chosen on validation only.
Test class balance: 2036 phishing / 2102 benign (49% phishing). With
that balance accuracy alone misleads, so precision, recall and false-positive rate are shown.

## Test-set results

| Model | Precision | Recall | FPR | F1 | PR-AUC | TP / FP / TN / FN |
|---|---|---|---|---|---|---|
| URL random_forest (calibrated) | 0.982 | 0.918 | 0.0167 | 0.949 | 0.992 | 1870 / 35 / 2067 / 166 |
| URL hist_gradient_boosting (calibrated) | 0.990 | 0.946 | 0.0095 | 0.968 | 0.995 | 1927 / 20 / 2082 / 109 |
| Baseline: rule-only URL scorer | 0.954 | 0.184 | 0.0086 | 0.308 | 0.838 | 374 / 18 / 2084 / 1662 |
| Ablation: host-only features (RF) | 0.991 | 0.766 | 0.0067 | 0.864 | 0.944 | 1559 / 14 / 2088 / 477 |
| Text model (wording only) | 1.000 | 1.000 | 0.0000 | 1.000 | 1.000 | 233 / 0 / 217 / 0 |
| Final score (URL + text) | 0.998 | 0.938 | 0.0019 | 0.967 | 0.998 | 1910 / 4 / 2098 / 126 |

Selected URL model: **hist_gradient_boosting** (threshold 0.733, chosen on validation with FPR cap 0.02).

If only 1% / 10% of real mail were phishing, the selected model's precision would be about
0.501 / 0.917
(computed from measured recall and FPR).

## Model families
- random_forest: trained (val PR-AUC 0.9918)
- hist_gradient_boosting: trained (val PR-AUC 0.9948)
- xgboost: skipped (XGBoostError: 
XGBoost Library (libxgboost.dylib) could not be loaded.
Likely causes:
  * OpenMP runtime is not installed
    - vcomp140.dll or libgomp-1.dll for Windows
    )
- lightgbm: skipped (OSError: dlopen(/Users/gauravraj/Downloads/quishing-to-incident/.venv/lib/python3.11/site-packages/lightgbm/lib/lib_lightgbm.dylib, 0x0006): Library not loaded: @rpath/l)

## Final score
final = 0.80 x url_score + 0.20 x text_score; threshold 0.768.
Weight picked on validation PR-AUC over the grid [0.6, 0.65, 0.7, 0.75, 0.8, 0.85, 0.9, 0.95]. Link label is the truth; wording drawn from the other class 15% of the time.
If the chosen weight sits at the top of the grid, the wording signal is adding little beyond the link.

## UCI benchmark (second model, not used in live scoring)
UCI Phishing Websites (deduplicated rows): 5785 rows, 30 page features. Test precision 0.977, recall 0.942, FPR 0.0238. Top features: SSLfinal_State (0.3477), URL_of_Anchor (0.2494), having_Sub_Domain (0.061), Prefix_Suffix (0.0579), web_traffic (0.0578). Page-feature benchmark only. Not usable on QR links without visiting the site.

## What drives the URL model
- subdomain_depth: 0.186
- path_length: 0.113
- entropy_path: 0.087
- host_length: 0.086
- entropy_host: 0.082
- is_free_hosting: 0.082
- url_length: 0.072
- path_segments: 0.070
- num_digits_url: 0.044
- longest_label_len: 0.033

## Latency
Scoring one link (features + model): median 3.58 ms, p95 5.99 ms (n=200).

## Limits (also in docs/DATA_AND_ASSUMPTIONS.md)
- Benign URLs are built from Tranco DOMAINS plus generic path shapes, not real browsing URLs.
- PhishTank is a static snapshot with community labels.
- The URL model sees link text only, never the landing page.
- Scores are risk estimates for an analyst to review, not proof.
