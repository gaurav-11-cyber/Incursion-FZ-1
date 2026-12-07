# Quishing-to-Incident (FZ-1)

Reads a suspicious email, decodes the QR code inside it **without visiting the link**,
and (in later phases) scores the link, finds a strange login for the same user and joins
everything into one incident timeline.

**Status: Phase 1 done** (email and QR reader). Phases 2 to 7 are next.

## Run (Phase 1)

```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate        macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt

python -m pytest -q          # all tests should pass
python -m src.ingest         # decode every fixture and print defanged links
python scripts/make_fixtures.py   # optional: rebuild the fixtures
```

## Safety rules built in
- No network calls anywhere in `src/ingest` (a test blocks sockets and a second test scans imports).
- Shortened links are looked up in `data/fixtures/short_links.json` only.
- Links are defanged on screen: `hxxp://paytm-verify-login[.]example/a?id=1`.
- Fixtures use reserved domains (`.example`, `.test`) only.
- Outputs are risk signals for review, never proof of guilt.

## Layout
See `docs/ARCHITECTURE.md`. Data sources and assumptions: `docs/DATA_AND_ASSUMPTIONS.md`.

<!-- phase2:begin -->
## Phase 2: phishing classifier (`src/classify`)

**What it does.** Takes a link from Phase 1 and returns a `LinkScore`: a URL risk score, a message-wording score,
a combined final score, and the top reasons in plain English. Scores are risk estimates for an analyst to review,
not proof of an attack. Everything is offline: links are only ever read as text, never opened.

**Run it**

```bash
pip install -r requirements-phase2.txt          # scikit-learn, pandas, joblib, xgboost, lightgbm
python -m pytest tests/test_classify.py -q      # 23 tests, no network
python -m src.classify.train                    # trains on data/raw/, writes models/ and reports/
python -m src.classify.train --synthetic        # fallback if raw data is missing (pipeline check only)
python -m src.classify.score_fixtures           # scores the 12 fixture emails (defanged output)
```

```python
from src.ingest import ingest_file
from src.classify.scoring import LinkScorer
scorer = LinkScorer()
parsed, links = ingest_file("data/fixtures/emails/<file>")
for s in scorer.score_message(parsed, links):   # only payload_type == "url" links are scored
    print(s.url, s.final_score, s.top_reasons)
```

**Models.** (1) URL-lexical model (main): features from URL text only, Random Forest vs scikit-learn gradient boosting
(XGBoost and LightGBM are tried too, and skipped automatically when `libomp` is missing, as on the dev Mac),
probabilities calibrated, best family and threshold chosen on validation only. (2) Text model: TF-IDF + logistic
regression. (3) UCI benchmark: page features, second model, never used on live links. Final score =
`w x url_score + (1 - w) x text_score`, `w` chosen on validation. Baselines: rule-only URL scorer and a host-only
ablation. Results: `reports/phase2_report.md` and `reports/phase2_metrics.json` (our held-out split, not the
organisers' set).

**Results (our held-out test split, 4,138 links, about 49% phishing; not the organisers' set).** Numbers can shift
slightly with library versions; `reports/phase2_report.md` is the source of truth.

| Model | Precision | Recall | False-positive rate |
|---|---|---|---|
| URL model (gradient boosting, selected on validation) | 0.990 | 0.946 | 0.0095 |
| Rule-only baseline | 0.954 | 0.184 | 0.0086 |
| Host-only ablation | 0.991 | 0.766 | 0.0067 |
| Final score (URL + text) | 0.998 | 0.938 | 0.0019 |

Known weakness: the full model leans on path and query shape, and our benign URLs are built from domains plus generic
paths, so part of that gain may not carry over to real traffic. The host-only row is the cautious figure.

**Shorteners.** A shortened link is scored on its mock-resolved destination (`resolved_url`) when there is one, and
"uses a URL shortener" is always a risk signal (a fixed uplift: `score + (1 - score) x 0.25`).
<!-- phase2:end -->
