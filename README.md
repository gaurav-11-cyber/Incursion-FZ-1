# Quishing-to-Incident (FZ-1)

<p align="center"><img src="docs/assets/incursion-2027-banner.png" alt="GDG on Campus DYPIT Pune presents Incursion 2027" width="100%"></p>

<!-- phase7:readme -->
A prototype for GDG DIT x Incursion 2027, Firewall Zero, problem statement FZ-1. It reads a suspicious email,
**decodes the QR code inside it without ever visiting the link**, scores the link and the wording, finds a strange login
for the same person in simulated authentication logs, and joins the evidence into **one incident timeline** that an
analyst can read and challenge.

Why it exists: ordinary email scanners read text links, so a phishing link hidden inside a QR image goes unseen. We
decode the image, score what is inside, and tie the email to what happened next on the account.

Everything here is a **risk score for review, never proof of guilt**.

| | |
|---|---|
| **Demo video** | https://drive.google.com/file/d/1N_yHyO2kG6hltHJSKRHxHwl1ZnQKf3pX/view?usp=sharing |
| **Live demo** | none (runs locally with `make app`) |
| **Project details** | `docs/PROJECT_DETAILS.md` (description, stack, features, scalability, feasibility, impact) |
| **Stack** | Python 3.11, scikit-learn, OpenCV, Streamlit, Plotly |

## Screenshots

![1 Inbox and ingest](docs/img/1_Inbox_and_ingest.png)

![2 Email analysis QR decoded](docs/img/2_Email_analysis_QR_decoded.png)

![3 Incident timeline](docs/img/3_Incident_timeline.png)

![4 Metrics](docs/img/4_Metrics.png)

![5 Silo scanner vs pipeline](docs/img/5_Silo_scanner_vs_pipeline.png)


## Results

**Link classifier, our own held-out test split** (4,138 links, 50% phishing; real PhishTank and Tranco data, never trained on or tuned on):

| Model | Precision | Recall | False-positive rate |
|---|---|---|---|
| Link model only (the cautious figure) | 0.979 | 0.897 | 0.0187 |
| Final score (link model + wording) | 0.969 | 0.955 | 0.0303 |
| Rule-only baseline | 0.954 | 0.201 | 0.0096 |

If phishing were only 1% of mail, precision of the final score would be 0.242 (10%: 0.778). The wording model was trained on a small synthetic corpus, so the final-score row is optimistic.

**The QR gap, on the 12 hand-built fixture messages** (demo-sized, not a production rate):

| System | Precision | Recall | False-positive rate |
|---|---|---|---|
| 1. Silo scanner (reads plain-text and HTML links only) | 1.000 | 0.222 | 0.0000 |
| 2. Rule-only scorer | 1.000 | 0.556 | 0.0000 |
| 3. Our classifier (QR decode + model) | 1.000 | 0.778 | 0.0000 |
| 4. Full pipeline (+ correlation) | 1.000 | 0.889 | 0.0000 |

The silo scanner missed 7 of 8 QR phishing messages; our pipeline caught 7.

**Correlation and speed** (simulated logs, seeded attacks):

- Incident-correlation accuracy 1.000, grouping accuracy 1.000 on 12 fixtures.
- Alert reduction inside incidents: 11 alerts -> 4 incidents (2.8x).
- Alert-processing latency, message file to incident: median 581 ms, p95 1686 ms (almost all of it is QR decoding).
- Safe-link stress set (75 hand-written ordinary links): 15 false alarms (20%). We did not tune on this set.

The organizers confirmed they provide no dataset, so every number above comes from public data (PhishTank phishing links, Tranco benign domains, UCI Phishing Websites for a benchmark) and our own clearly labelled synthetic logs and fixtures. They are our own splits, not an external benchmark, so they are not comparable with other teams' numbers. Full tables: `reports/eval_summary.md`.

## Run it (three commands)

Python 3.11 is what we developed on.

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
make eval        # prints and saves every number above (reports/eval_summary.md), no network, no raw data needed
make app         # opens the dashboard at http://localhost:8501
```

`make test` runs the test suite. The trained models, fixtures and simulated logs are committed, so a fresh clone runs
without downloading anything. Training from scratch needs the public datasets in `data/raw` (see
`docs/DATA_AND_ASSUMPTIONS.md`); you do not need it to run or evaluate.

## How it works

```mermaid
flowchart LR
  A["Email, PDF or image<br/>(.json / .eml fixtures)"] --> B["Ingest<br/>parse, decode QR offline,<br/>mock short-link table, defang"]
  B --> C["Classify<br/>link model + wording model<br/>(English, Hindi, Marathi)"]
  L["Simulated auth logs<br/>100 users, 30 days, seed 2027"] --> D["Detectors<br/>odd logins, forwarding rules"]
  C --> E["Correlate<br/>who + when + what happened next"]
  D --> E
  E --> F["Incidents<br/>one timeline, evidence, why joined"]
  F --> G["Streamlit dashboard<br/>and make eval"]
  G -. analyst labels .-> C
```

Details and module list: `docs/ARCHITECTURE.md`.

**Dashboard pages:** Inbox and ingest, Email analysis (QR image, defanged link, score against threshold, "why was this
flagged", silo scanner next to ours), Logs view, Incident view ("why were these alerts joined"), Analyst feedback,
Metrics, Demo replay.

**Bonus features:** Hindi and Marathi phishing wording; a "why was this flagged" explanation; analyst
Confirm/Reject buttons that refit the link model with before/after metrics on a held-out split.

## Safety rules built in

- No link is ever opened. QR codes are decoded from image bytes; a test blocks sockets and another scans imports.
- Short links are looked up in a local mock table, never over the network ("uses a shortener" is a risk signal).
- Links and IPs are shown defanged (`hxxp://example[.]test`). Fixtures use reserved domains (`.example`, `.test`).
- Data is public, synthetic or written by us. No real personal data. The `label` field is never a model input.
- Public data (PhishTank, Tranco, UCI) and our own clearly labelled synthetic data only; the organizers provide no
  dataset. Test splits are measured once and never tuned on.

## Honest limitations

- The simulated logs follow rules we wrote, so correlation scores show the method works on known patterns, not
  production performance. The generator is explained exactly in `docs/DATA_AND_ASSUMPTIONS.md`.
- The wording models are trained on small synthetic corpora (English, Hindi, Marathi) and are optimistic.
- The link model sees link text only; phishing on hacked legitimate sites can look normal.
- The 12 fixtures are a demo-sized set. Two QR phishing messages are hard: msg-006 is still missed, and msg-002 is
  caught only because correlation joins it to a suspicious login.
- Feedback retraining uses a handful of labels among about 19,000 training rows; it demonstrates the mechanism.

## Documents

| File | What is in it |
|---|---|
| `docs/ARCHITECTURE.md` | Diagram, modules, data shapes |
| `docs/DATA_AND_ASSUMPTIONS.md` | Data sources, the log simulator, assumptions, limitations, baselines |
| `docs/LICENSES_AND_DISCLOSURES.md` | Every external library and dataset with its licence |
| `docs/DEMO_SCRIPT.md` | 3 to 4 minute demo script |
| `docs/DEVELOPMENT_LOG.md` | Phase-by-phase notes from the build |
| `reports/` | `eval_summary.md` and the per-phase reports behind each number |

## Layout

```
src/ingest     email parse, QR decode, PDF, mock shortener, defang
src/classify   link model, wording models, scoring, explanations of features
src/logsim     seeded authentication-log simulator
src/anomaly    login and forwarding-rule detectors
src/correlate  identity + time + trail correlation into incidents
src/evaluate   make eval, baselines, explain, demo replay
src/feedback   analyst labels, refit, before/after
app/           Streamlit dashboard
data/          fixtures and simulated logs (data/raw, the public datasets, is git-ignored)
```
