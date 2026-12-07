# Architecture (Phase 1 view)

```
message fixture (.json / .eml)
        |
   email_parser  ---> body text, HTML, attachment bytes
        |
   url_extractor ---> plain_text and html_href links
   pdf_reader    ---> PDF pages as images
   qr_decoder    ---> several decoders x several cleaned copies of each image, union of results
        |
   shortener     ---> local mock table only (never the network)
        |
   defang        ---> safe display string
        v
   list[ExtractedLink]
```

## Phase 1 extras added to ExtractedLink (both optional, with defaults)
- `payload_type`: url | upi | phone | wifi | email | sms | other
- `resolved_url`: destination from the local mock shortener table, else null

## QR decoding approach
Decoders: OpenCV `QRCodeDetector` (single and multi), OpenCV `QRCodeDetectorAruco`;
pyzbar and zxing-cpp are used automatically when installed.
Image copies tried: original with white border, upscaled (small images), Otsu threshold,
sharpened, sharpened plus threshold, and 90/180/270 degree rotations. Results are
combined and de-duplicated.

<!-- phase2:begin -->
## Module 2: Phishing classifier (`src/classify`)

```
ExtractedLink (payload_type == "url")  --+
                                          +--> features.py (URL text only) --> url_model.py (RF / HistGB / XGB / LGBM, calibrated) --> url_score
resolved_url (if is_shortener)  ----------+                                          |                                          (+ shortener uplift)
Message subject + body_text --> text_model.py (TF-IDF + logistic regression) -------------------------------------------------> text_score
                                                                                                                                    |
final_score = w x url_score + (1 - w) x text_score  (w and the flag threshold chosen on validation)  --> LinkScore + top_reasons
```

| File | Job |
|---|---|
| `settings.py` | paths, seed, split sizes, FPR cap, weight grid, shortener uplift |
| `brands.py` | brand to official-domain map, suspicious words and TLDs, free-hosting and shortener lists |
| `features.py` | 39 URL-text features (no network, no DNS); `is_shortener` is excluded from the model and applied as a documented uplift |
| `rules.py` | reason table: drives the rule-only baseline and the "top reasons" text |
| `data.py` | loaders for PhishTank CSV, Tranco CSV, UCI ARFF; benign URL builder; domain-grouped train/val/test split |
| `url_model.py`, `text_model.py`, `uci_benchmark.py` | the three models |
| `metrics.py` | precision, recall, FPR, confusion matrix, class balance; threshold picked on validation |
| `train.py` | one command: data, split, models, baselines, weights, reports |
| `scoring.py` | `LinkScorer`: link in, `LinkScore` out (defanged URL, reasons) |
| `synthetic.py` | labelled synthetic fallback and test fixtures (never real data) |

**Design choices.**
- Splits are grouped by registered domain (or full host on free-hosting sites), so one site never sits in both
  train and test. PhishTank rows are capped per host group so one host cannot dominate.
- Thresholds, model choice and the url/text weight use the validation split only. The test split is read once, to report.
- `label` in fixtures is never a model input.
- `scheme` and a leading `www.` are not features, because the benign training URLs are built from bare domains.
- A host-only ablation is reported next to the full model, to show how much the model leans on path and query shape
  (the weakest part of the benign set).
- Model families: Random Forest, scikit-learn HistGradientBoosting, XGBoost, LightGBM. A family that cannot load
  (XGBoost and LightGBM need `libomp`, which could not be installed on the dev Mac) is recorded as skipped in the
  report and the run continues. The family with the best validation PR-AUC is saved.
- Known weakness: the model relies on path and query shape (host-only recall is about 0.77 against 0.95 for the full
  model), and our benign paths are generated. Fixture check: 7 of 9 phishing messages flagged, 0 false alarms; two
  plain hyphenated hosts on the `.example` TLD are missed.
- Shared shape: `LinkScore` in `src/common/schemas.py` (`msg_id, url, url_score, text_score, final_score, top_reasons`).
  `url` is the defanged form. `text_score` is `None` when no message wording was supplied (final = url score).
<!-- phase2:end -->
