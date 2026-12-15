# Architecture

<!-- phase7:begin -->
## Overview (final)

```mermaid
flowchart LR
  A["Email, PDF or image<br/>(.json / .eml fixtures)"] --> B["Ingest<br/>src/ingest"]
  B --> C["Classify<br/>src/classify"]
  L["Simulated auth logs<br/>src/logsim"] --> D["Detectors<br/>src/anomaly"]
  C --> E["Correlate<br/>src/correlate"]
  D --> E
  E --> F["Incidents + evidence"]
  F --> G["Dashboard app/ and make eval src/evaluate"]
  G -. labels .-> H["Feedback refit<br/>src/feedback"]
  H -.-> C
```

| Stage | Input | Output | Offline guarantee |
|---|---|---|---|
| Ingest | message file (.json, .eml), attached images and PDFs | `ExtractedLink` list, links defanged | QR decoded from bytes; short links from `data/fixtures/short_links.json` only |
| Classify | `ExtractedLink` + message text | `LinkScore` (link score, wording score, final score, reasons) | models loaded from `models/`; links read as text only |
| Logs and detectors | seeded simulator (seed 2027) | `LogEvent` stream and `Alert` list | no real data |
| Correlate | flagged `LinkScore` + `Alert`s | `Incident` with evidence block (identity, time, trail) | pure computation |
| Evaluate / dashboard | all of the above | `reports/eval_summary.*`, seven dashboard pages | reads saved reports and models |

The sections below describe each stage in the order it was built.
<!-- phase7:end -->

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


<!-- phase3:architecture:start -->
## Log lane: simulator and detectors (Phase 3)

```
SimConfig + seed
      |
src/logsim  ---> data/logs/auth_events.jsonl   (LogEvent per line)
      |      ---> data/logs/ground_truth.json   (attacks + fixture_expectations)
      v
src/anomaly
  RuleDetectors (one pass per user, in time order)
    impossible_travel | new_country | odd_hours | new_device | failure_burst | post_compromise
  isolation_forest_hits (IsolationForest on per-sign-in features)
  hits_to_alerts: one Alert per suspicious event, noisy-OR score, all reasons kept
      |
      +--> data/logs/alerts.jsonl   (Alert, kind="login_anomaly", evidence_ref = event_id)
      +--> reports/phase3_anomaly_metrics.json, reports/phase3_report.md
```

Shared shapes (in `src/common/schemas.py`):

- `LogEvent` gained two optional fields, agreed for Phase 3: `action` (`"login"` by default,
  or `"mail_forward_rule"` or `"file_download"`) and `detail` (e.g. `to=...`, `files=640`).
  Older code that builds a LogEvent without them still works.
- `Alert` is unchanged. Post-compromise actions also use `kind="login_anomaly"`; the reason text says what happened.

What Phase 4 gets:

- `alerts.jsonl`: user, time, score, reasons, and `evidence_ref` pointing at the event.
- `auth_events.jsonl`: the event behind each alert, with IP, device and user agent for the
  "shared trail" link (the demo's forwarding rule shares IP 203.0.113.9 and device dev-777
  with the Frankfurt login).
- `ground_truth.json` → `attacks[].linked_msg_ids` and `fixture_expectations`: the answer key
  for measuring correct joins and correct non-joins.

Commands: `python -m src.logsim --seed 2027`, then `python -m src.anomaly`.
<!-- phase3:architecture:end -->

<!-- phase4:begin -->
## Correlation engine (Phase 4)

```
LinkScore (per msg) ─┐
Message fixtures ────┼─> pair candidates (same user, chain starts 0-72 h after email)
alerts.jsonl ──> chains (shared IP/device) ─┘        │
auth_events.jsonl ──> per-user baseline before email ─> trail score
                                                     │
                      pair score + gates ──> Incident (timeline, explanation, actions, ATT&CK)
                                         └─> standalone alerts (fairness rule)
```

Run: `python -m src.correlate` (writes incidents) and `python -m src.correlate.evaluate` (metrics).
<!-- phase4:end -->

<!-- phase6:begin -->
## Wording models (Phase 6)

`LinkScorer.score_url_text` picks the wording model by script: Devanagari text goes to
`src/classify/multilingual.py` (trained in memory from its sample file), all other text to the English
TF-IDF model. Both feed the same `w x URL + (1 - w) x text` score (w is stored in `models/classifier_meta.json`), so no shared data shape changed.
<!-- phase6:end -->

<!-- phase6c:begin -->
## Explanation layer (Phase 6)

`src/evaluate/explain.py` sits beside `demo.py`. It reads the scorer, the correlation config and the stored incident
evidence and returns plain dictionaries for the dashboard. No shared data shape changed.
<!-- phase6c:end -->

<!-- phase6d:begin -->
## Feedback loop (Phase 6)

`src/feedback/` (store, cache, retrain, compare) is used by the dashboard and a small command line. It reads the base
models and writes only to `models/feedback/`. No shared data shape changed.
<!-- phase6d:end -->
