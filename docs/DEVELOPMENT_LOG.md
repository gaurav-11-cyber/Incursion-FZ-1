# Development log (phase-by-phase notes)

The original README, kept for history. Numbers here may be older than `README.md`; `reports/` is the source of truth.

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

**Results (our held-out test split, 4,138 links, about 50% phishing; not the organisers' set).** Numbers can shift
slightly with library versions; `reports/phase2_report.md` is the source of truth.

| Model | Precision | Recall | False-positive rate |
|---|---|---|---|
| URL model (gradient boosting, selected on validation) | 0.979 | 0.897 | 0.0187 |
| Rule-only baseline | 0.954 | 0.201 | 0.0096 |
| Host-only ablation | 0.983 | 0.793 | 0.0135 |
| Final score (URL + text) | 0.969 | 0.955 | 0.0303 |

Known weakness: the full model leans on path and query shape, and our benign URLs are built from domains plus generic
paths, so part of that gain may not carry over to real traffic. The host-only row is the cautious figure.

**Shorteners.** A shortened link is scored on its mock-resolved destination (`resolved_url`) when there is one, and
"uses a URL shortener" is always a risk signal (a fixed uplift: `score + (1 - score) x 0.25`).
<!-- phase2:end -->


<!-- phase3:readme:start -->
## Phase 3: simulated logs and login anomalies

The log simulator writes 30 days of sign-ins for 100 invented users (seed 2027) and injects 43
known attacks, including the demo: user042 signs in from Frankfurt at 12:15 on 10 Dec, two
hours after the QR phishing email, then creates a forwarding rule. Six readable rules and an
IsolationForest turn suspicious events into `Alert`s with plain reasons, for example
"Frankfurt login 25 minutes after Bhubaneswar login (7,385 km, about 17,725 km/h)".

```
python -m src.logsim --seed 2027 --out data/logs
python -m src.anomaly
python -m pytest -q tests/test_logsim.py tests/test_anomaly.py
```

Held-out seeds 101-105: recall 98.1 %, event-level false-positive rate 0.7 %, but about
55 % of alerts are false. The logs are simulated, so these numbers show the method works on
known patterns, not real-world performance. Details: `reports/phase3_report.md` and
`docs/DATA_AND_ASSUMPTIONS.md`.
<!-- phase3:readme:end -->

<!-- phase5:begin -->
## Run it (three commands)

```
make run    # read the fixtures, decode QR codes offline, score, correlate -> data/incidents/
make eval   # print and save every required number -> reports/eval_summary.json and .md
make app    # open the dashboard; the full demo runs without touching code
```

The dashboard has seven pages: Inbox & ingest, Email analysis (QR image, defanged link, score vs threshold,
silo scanner next to ours), Logs view (map and timeline with anomalies), Incident view (one timeline and the
"why was this joined" breakdown), Metrics, and Demo replay (msg-001 through ingest, score and correlate).

Safety: nothing opens a URL. QR codes are decoded from image bytes, shortened links go through a local mock
table, and links and IPs are shown defanged. Scores are risk indicators for analyst review, not proof.
<!-- phase5:end -->

<!-- phase6:begin -->
## Bonus: Hindi and Marathi messages

Devanagari wording is scored by a separate small model (character n-grams plus logistic regression).
English scoring is unchanged. Samples are in `src/classify/multilingual_samples.py` and four QR fixtures
are in `data/fixtures/multilingual/`.

```
python scripts/make_multilingual_fixtures.py
python -m src.classify.multilingual
```

On 12 held-out messages per language (6 phishing, 6 safe), Hindi and Marathi each caught 6 of 6 and wrongly
flagged 1 of 6. The set is tiny, synthetic and written by the same team, so this is optimistic.
<!-- phase6:end -->

<!-- phase6b:begin -->
## Link-model retrain: more varied safe links (Phase 6)

**What went wrong.** Tranco gives domains only, so safe training links were domain + a path from about 28 fixed
templates. The model learned that an unfamiliar path means phishing. Ordinary safe links such as a news article or a
school notice were flagged.

**What changed.** Safe links now get paths from `src/classify/benign_paths.py` (open vocabulary, random depth, ids,
file endings, query strings) for 70% of
them. The rest keep the old hand-written shapes, including login-like paths. Models, thresholds and reports were retrained.

**Result on our held-out split (n=4138, 50% phishing).**

| Model | Precision | Recall | False-positive rate |
|---|---|---|---|
| URL model | 0.979 | 0.897 | 0.0187 |
| Final score (URL + text) | 0.969 | 0.955 | 0.0303 |

Precision if phishing were 1% / 10% of mail: 0.242 / 0.778.
- Safe-link stress set (75 hand-written safe links with ordinary paths, never used for training or tuning): 15 false alarms (20%), down from 60 (80%) before the retrain.

**Read this honestly.**
- Held-out numbers can look worse than the first version on purpose: the old safe links were too easy, so the earlier figures were too good.
- At realistic prevalence (1% phishing) most flags would still be false alarms. This is a triage score for an analyst, not a verdict.
- The stress set is small, written by us, and still shows false alarms. The safe links in the held-out split come from the same generator as the training links, so they stay more regular than real traffic.
- The final-score weight (0.65 URL / 0.35 text) was chosen on validation using a synthetic wording corpus that the text model separates perfectly, so the combined row is optimistic. The URL-only row is the cautious figure.
- The final-score test false-positive rate (3.0%) is above the 2% cap used to pick the threshold on validation.
<!-- phase6b:end -->

<!-- phase6c:begin -->
## Bonus: why was this flagged?

On **Email analysis**, every scored link has an expander that shows how its score was built (link-model score,
shortener uplift, wording score, weights, threshold), the plain-English reasons, the words that raised the wording
score, and a what-if table that resets each family of link features to a typical safe link. For messages that were
not joined into an incident it says why not. On **Incident view**, "Why were these alerts joined?" writes out the
identity, time and trail evidence with the exact arithmetic.
<!-- phase6c:end -->

<!-- phase6d:begin -->
## Bonus: analyst feedback

On **Email analysis** an analyst can press *Confirm phishing* or *Mark safe* on any scored link. The **Analyst
feedback** page lists the labels and refits the link model on the training split plus those labels (each label counts
20 times). The decision threshold is re-picked on the validation split only; the held-out test split is never fitted
and is only measured, before and after. The base models are never overwritten (the refit lives in `models/feedback/`),
and *Reset* puts everything back. Links on domains that belong to the held-out split cannot be labelled.

```
python -m src.feedback cache     # once, needs data/raw; must say the cache reproduces the saved report: YES
python -m src.feedback demo      # 3 prepared labels
python -m src.feedback retrain   # before/after table
python -m src.feedback reset
```

Honest limits: a handful of labels among about 19,000 training rows, so the weight is what makes them matter; the
labelled messages are then scored on data they were trained on, so the fixture table also shows a fair subset that
excludes them. The dashboard now has seven pages.
<!-- phase6d:end -->
