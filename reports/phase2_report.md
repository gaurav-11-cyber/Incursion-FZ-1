# Phase 2 report: phishing classifier

Created 2026-12-12T18:22:38+00:00 · seed 42 · runtime 11.8 s

**URL data:** REAL (PhishTank snapshot + Tranco domains)
**Text data:** SYNTHETIC wording corpus (optimistic: far easier than real mail)
**Rows:** {'train': 19310, 'val': 4138, 'test': 4138}

All numbers below are on OUR held-out test split (domain-grouped, never used for tuning). They are NOT the
organisers' official numbers. Thresholds, model choice and weights were chosen on validation only.
Test class balance: 2058 phishing / 2080 benign (50% phishing). With
that balance accuracy alone misleads, so precision, recall and false-positive rate are shown.

## Test-set results

| Model | Precision | Recall | FPR | F1 | PR-AUC | TP / FP / TN / FN |
|---|---|---|---|---|---|---|
| URL random_forest (calibrated) | 0.978 | 0.869 | 0.0192 | 0.920 | 0.984 | 1788 / 40 / 2040 / 270 |
| URL hist_gradient_boosting (calibrated) | 0.979 | 0.897 | 0.0187 | 0.936 | 0.988 | 1846 / 39 / 2041 / 212 |
| Baseline: rule-only URL scorer | 0.954 | 0.201 | 0.0096 | 0.332 | 0.806 | 414 / 20 / 2060 / 1644 |
| Ablation: host-only features (RF) | 0.983 | 0.793 | 0.0135 | 0.878 | 0.947 | 1631 / 28 / 2052 / 427 |
| Text model (wording only) | 1.000 | 1.000 | 0.0000 | 1.000 | 1.000 | 233 / 0 / 217 / 0 |
| Final score (URL + text) | 0.969 | 0.955 | 0.0303 | 0.962 | 0.993 | 1966 / 63 / 2017 / 92 |

Selected URL model: **hist_gradient_boosting** (threshold 0.674, chosen on validation with FPR cap 0.02).

If only 1% / 10% of real mail were phishing, the selected model's precision would be about
0.326 / 0.842
(computed from measured recall and FPR).

## Model families
- random_forest: trained (val PR-AUC 0.9811)
- hist_gradient_boosting: trained (val PR-AUC 0.9831)
- xgboost: skipped (XGBoostError: 
XGBoost Library (libxgboost.dylib) could not be loaded.
Likely causes:
  * OpenMP runtime is not installed
    - vcomp140.dll or libgomp-1.dll for Windows
    )
- lightgbm: skipped (OSError: dlopen(/Users/gauravraj/Desktop/quishing-to-incident/.venv/lib/python3.11/site-packages/lightgbm/lib/lib_lightgbm.dylib, 0x0006): Library not loaded: @rpath/lib)

## Final score
final = 0.65 x url_score + 0.35 x text_score; threshold 0.502.
Weight picked on validation PR-AUC over the grid [0.6, 0.65, 0.7, 0.75, 0.8, 0.85, 0.9, 0.95]. Link label is the truth; wording drawn from the other class 15% of the time.
If the chosen weight sits at the top of the grid, the wording signal is adding little beyond the link.

## UCI benchmark (second model, not used in live scoring)
UCI Phishing Websites (deduplicated rows): 5785 rows, 30 page features. Test precision 0.977, recall 0.942, FPR 0.0238. Top features: SSLfinal_State (0.3477), URL_of_Anchor (0.2494), having_Sub_Domain (0.061), Prefix_Suffix (0.0579), web_traffic (0.0578). Page-feature benchmark only. Not usable on QR links without visiting the site.

## What drives the URL model
- subdomain_depth: 0.211
- host_length: 0.107
- is_free_hosting: 0.093
- entropy_host: 0.090
- path_length: 0.087
- entropy_path: 0.073
- path_segments: 0.070
- url_length: 0.040
- longest_label_len: 0.039
- num_dots_url: 0.026

## Latency
Scoring one link (features + model): median 5.19 ms, p95 6.43 ms (n=200).

## Limits (also in docs/DATA_AND_ASSUMPTIONS.md)
- Benign URLs are built from Tranco DOMAINS plus generic path shapes, not real browsing URLs.
- PhishTank is a static snapshot with community labels.
- The URL model sees link text only, never the landing page.
- Scores are risk estimates for an analyst to review, not proof.
