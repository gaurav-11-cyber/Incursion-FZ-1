"""Phase 7: write the final README (numbers read from reports/), add the architecture picture, patch the
requirements, Makefile and docs. Safe to run more than once.

The old README (the phase-by-phase notes) is kept once as docs/DEVELOPMENT_LOG.md.
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
MARK = "<!-- phase7:readme -->"


def jload(name):
    p = REPORTS / name
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def f3(x):
    return "n/a" if x is None else f"{x:.3f}"


def f4(x):
    return "n/a" if x is None else f"{x:.4f}"


def row(name, m):
    return f"| {name} | {f3(m.get('precision'))} | {f3(m.get('recall'))} | {f4(m.get('false_positive_rate'))} |"


def results_block():
    ev = jload("eval_summary.json")
    if not ev:
        return "_Run `make eval` to create the results tables (`reports/eval_summary.md`)._"
    h = ev["classification"]["heldout_url_split"]
    fx = ev["classification"]["fixtures"]
    co = ev["correlation"]
    la = ev["latency"]["end_to_end"]
    ar = ev["alert_reduction"]["in_incidents"]
    b = fx["baselines"]
    fin, url, rule = h["final_score"], h["url_model_only"], h["rule_baseline"]
    out = []
    out.append(f"**Link classifier, our own held-out test split** ({h['split_rows']['test']:,} links, "
               f"{round(100 * fin['class_balance']['phish_share'])}% phishing; real PhishTank and Tranco data, "
               "never trained on or tuned on):\n")
    out.append("| Model | Precision | Recall | False-positive rate |\n|---|---|---|---|")
    out.append(row("Link model only (the cautious figure)", url))
    out.append(row("Final score (link model + wording)", fin))
    out.append(row("Rule-only baseline", rule))
    out.append(f"\nIf phishing were only 1% of mail, precision of the final score would be "
               f"{f3(fin.get('precision_if_1pct_phish'))} (10%: {f3(fin.get('precision_if_10pct_phish'))}). "
               "The wording model was trained on a small synthetic corpus, so the final-score row is optimistic.\n")
    out.append("**The QR gap, on the 12 hand-built fixture messages** (demo-sized, not a production rate):\n")
    out.append("| System | Precision | Recall | False-positive rate |\n|---|---|---|---|")
    out.append(row("1. Silo scanner (reads plain-text and HTML links only)", b["silo_scanner"]))
    out.append(row("2. Rule-only scorer", b["rule_only"]))
    out.append(row("3. Our classifier (QR decode + model)", b["full_classifier"]))
    out.append(row("4. Full pipeline (+ correlation)", b["full_pipeline"]))
    out.append(f"\nThe silo scanner missed {fx['qr_phish_missed_by_silo']['count']} of {fx['qr_phish_total']} QR "
               f"phishing messages; our pipeline caught {fx['qr_phish_caught_by_pipeline']['count']}.\n")
    out.append("**Correlation and speed** (simulated logs, seeded attacks):\n")
    out.append(f"- Incident-correlation accuracy {f3(co['correlation_accuracy'])}, grouping accuracy "
               f"{f3(co['grouping_accuracy'])} on {co['fixtures_evaluated']} fixtures.")
    out.append(f"- Alert reduction inside incidents: {ar['text']}.")
    out.append(f"- Alert-processing latency, message file to incident: median {la['median']:.0f} ms, "
               f"p95 {la['p95']:.0f} ms (almost all of it is QR decoding).")
    st = jload("phase6_benign_stress.json")
    if st:
        out.append(f"- Safe-link stress set (75 hand-written ordinary links): {st['false_alarms']} false alarms "
                   f"({round(100 * st['false_alarm_rate'])}%). We did not tune on this set.")
    out.append("\n"
               + ("The organizers' common test set was used for the headline numbers."
                  if ev["meta"].get("organizers_test_set_used")
                  else "The organizers confirmed they provide no dataset, so every number above comes from public data "
                       "(PhishTank phishing links, Tranco benign domains, UCI Phishing Websites for a benchmark) and our "
                       "own clearly labelled synthetic logs and fixtures. They are our own splits, not an external "
                       "benchmark, so they are not comparable with other teams' numbers. Full tables: "
                       "`reports/eval_summary.md`."))
    return "\n".join(out)


README = """# Quishing-to-Incident (FZ-1)

__BANNER__
__MARK__
A prototype for GDG DIT x Incursion 2027, Firewall Zero, problem statement FZ-1. It reads a suspicious email,
**decodes the QR code inside it without ever visiting the link**, scores the link and the wording, finds a strange login
for the same person in simulated authentication logs, and joins the evidence into **one incident timeline** that an
analyst can read and challenge.

Why it exists: ordinary email scanners read text links, so a phishing link hidden inside a QR image goes unseen. We
decode the image, score what is inside, and tie the email to what happened next on the account.

Everything here is a **risk score for review, never proof of guilt**.

| | |
|---|---|
| **Demo video** | __VIDEO__ |
| **Live demo** | __LIVE__ |
| **Project details** | `docs/PROJECT_DETAILS.md` (description, stack, features, scalability, feasibility, impact) |
| **Stack** | Python 3.11, scikit-learn, OpenCV, Streamlit, Plotly |
__SHOTS__
## Results

__RESULTS__

## Run it (three commands)

Python 3.11 is what we developed on.

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\\Scripts\\activate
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
"""

ARCH_BLOCK = """## Overview (final)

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

The sections below describe each stage in the order it was built."""

DATA_BLOCK = """## Where to look first (final)

- Current data sources, licences and terms: `docs/LICENSES_AND_DISCLOSURES.md`.
- The table below and the Phase 1 notes were written early and are kept for history; the Phase 2 to 6 sections
  further down are current. PDF handling: PyMuPDF is now an optional extra (AGPL); the default install renders no
  pages and instead extracts embedded images with pypdf, so a QR drawn as vector graphics inside a PDF needs the
  optional extra (`pip install -r requirements-optional.txt`).
- Data: the organizers confirmed they provide no dataset (public data or clearly labelled synthetic data only). Every
  headline number is from our own held-out split of public data and our own fixtures and simulated logs."""

PROJECT_DETAILS = """# Project details: Quishing-to-Incident (FZ-1)

GDG DIT x Incursion 2027, Firewall Zero, Round 2 working prototype. Numbers are in the README "Results" section and
`reports/eval_summary.md` (generated by `make eval`); this page does not repeat them so they cannot drift.

## Description

Quishing is phishing whose malicious link hides inside a QR code image. Email scanners that read text links never see
it, and even when the link is caught, the security team still has to work out whether anyone acted on it. Quishing-to-
Incident does both jobs. It decodes the QR image offline, scores the link and the message wording, finds suspicious
sign-in activity for the same person in authentication logs, and joins the evidence into one incident timeline with a
plain-English reason, ATT&CK tags and recommended actions for the analyst.

No link is ever opened. Outputs are risk scores for review, never proof of guilt.

## Features

- **QR and message ingest:** .eml and JSON messages, QR images, PDFs, defanged display of every link; short links
  resolved only from a local mock table.
- **Link classifier:** URL-lexical model (calibrated gradient boosting) plus a wording model, with a published
  threshold chosen on validation data only.
- **Detectors:** impossible-travel and new-country logins, new devices, bulk downloads, mailbox forwarding rules.
- **Correlation engine:** joins an email to a login trail by identity, time and trail evidence. It can rescue a message
  whose link scored below threshold, and refuses to join on identity alone.
- **Incident view:** one timeline, severity, confidence, recommended actions, and "why were these alerts joined".
- **Baselines and metrics:** text-only silo scanner, rule-only scorer, our classifier, full pipeline; precision,
  recall, false-positive rate, correlation accuracy, alert reduction, latency.
- **Bonuses:** Hindi and Marathi wording model; "why was this flagged" explanation with a what-if table; analyst
  Confirm/Reject labels that refit the link model with before/after metrics on a held-out split.
- **Dashboard:** seven Streamlit pages (Inbox and ingest, Email analysis, Logs view, Incident view, Analyst feedback,
  Metrics, Demo replay).

## Technology stack

Python 3.11; scikit-learn and joblib (models); pandas and NumPy; OpenCV (QR decoding); Pillow and pypdf (images, PDFs);
Streamlit and Plotly (dashboard); pytest (about 145 tests). Optional: PyMuPDF. All licences:
`docs/LICENSES_AND_DISCLOSURES.md`.

## Innovation

- Treats the QR image as the attack surface and ties the email to the account's behaviour afterwards, instead of
  scoring the link in isolation.
- Correlation can raise a below-threshold link into an incident when the login trail supports it, and every join comes
  with an arithmetic explanation.
- A built-in baseline shows the gap against a text-only scanner on the same messages.
- Honest evaluation: thresholds fixed on validation data, held-out test never tuned on, a separate hand-written
  safe-link stress set, and a bug we found and fixed (the link model over-flagged ordinary paths) is documented.

## Technical implementation

Stages are separate modules with plain data shapes (Message, ExtractedLink, LinkScore, LogEvent, Alert, Incident), so
each can be tested and replaced alone. A test blocks network sockets in the ingest stage and another scans imports.
`make eval` reproduces every number offline; `make fresh-test` proves a clean clone installs and runs.

## Scalability

What we measured: end-to-end processing of one message takes about half a second, almost all of it QR decoding; the
classifier takes a few milliseconds and correlation under a millisecond. Each message is independent until the
correlation step, so decoding and scoring can be run in parallel workers or behind a queue.

What we did not measure: large mail volumes or real log volumes. The logs are a seeded simulation of 100 users over 30
days, read from files. A production version would replace the file inputs with mail-gateway and identity-provider
streams, keep per-user recent login history in a store, and run the correlation over a sliding time window. That is
design intent, not something we have load-tested.

## Feasibility

It runs on a laptop with three commands, uses only permissively licensed libraries by default, and needs no network,
no GPU and no paid service. Inputs are standard (email files, QR images, authentication events). The main gaps before
real use are real labelled quishing data, real log connectors and tuning on an organisation's own baseline.

## Impact

Quishing slips past text-based scanners, and the cost to a team is the time spent connecting an email to what happened
afterwards. Joining the two cuts the alerts an analyst reads (11 alerts became 4 incidents in our demo data), gives a
ready explanation and recommended actions, and keeps every decision reviewable by a person. The demo numbers come from
simulated logs and 12 hand-built messages, so they show the method, not a production rate.

## Limitations (stated plainly)

Simulated logs follow rules we wrote; wording models are trained on small synthetic corpora; the link model sees only
link text; the organizers provide no dataset, so numbers are from our own held-out split of public data, not an external benchmark.

## Safety and data

No live links, no network calls, no real personal data; fixtures use reserved domains; links are defanged. Data sources
and licences: `docs/LICENSES_AND_DISCLOSURES.md` and `docs/DATA_AND_ASSUMPTIONS.md`.
"""

MAKE_BLOCK = """.PHONY: fresh-test

fresh-test: ## clone the committed repo into a temp folder, install, test, eval, start the app
	bash scripts/fresh_clone_test.sh"""


def put(path: Path, body: str, begin: str, end: str, after_first_line: bool = False) -> None:
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    block = f"{begin}\n{body}\n{end}"
    if begin in text and end in text:
        head, rest = text.split(begin, 1)
        text = head + block + rest.split(end, 1)[1]
    elif after_first_line and "\n" in text:
        first, rest = text.split("\n", 1)
        text = first + "\n\n" + block + "\n" + rest
    else:
        text = text.rstrip("\n") + "\n\n" + block + "\n"
    path.write_text(text, encoding="utf-8")
    print("updated", path.relative_to(ROOT))


def banner_line() -> str:
    if (ROOT / "docs" / "assets" / "incursion-2027-banner.png").exists():
        return '<p align="center"><img src="docs/assets/incursion-2027-banner.png" alt="GDG on Campus DYPIT Pune presents Incursion 2027" width="100%"></p>\n'
    return ""


def link_line(name: str, fallback: str) -> str:
    p = ROOT / name
    url = p.read_text(encoding="utf-8").strip() if p.exists() else ""
    return url if url else fallback


def shots_block() -> str:
    d = ROOT / "docs" / "img"
    imgs = sorted(d.glob("*.png")) if d.exists() else []
    if not imgs:
        return ""
    lines = ["\n## Screenshots\n"]
    for im in imgs:
        lines.append(f"![{im.stem.replace('_', ' ')}](docs/img/{im.name})\n")
    return "\n".join(lines) + "\n"


def main() -> None:
    readme = ROOT / "README.md"
    log = ROOT / "docs" / "DEVELOPMENT_LOG.md"
    old = readme.read_text(encoding="utf-8") if readme.exists() else ""
    if MARK not in old and old and not log.exists():
        log.write_text("# Development log (phase-by-phase notes)\n\nThe original README, kept for history. Numbers here "
                       "may be older than `README.md`; `reports/` is the source of truth.\n\n" + old, encoding="utf-8")
        print("saved", log.relative_to(ROOT))
    text = (README.replace("__MARK__", MARK).replace("__RESULTS__", results_block())
            .replace("__VIDEO__", link_line("docs/VIDEO_LINK.txt", "add the link to docs/VIDEO_LINK.txt, then re-run this script"))
            .replace("__LIVE__", link_line("docs/LIVE_DEMO_LINK.txt", "none (runs locally with `make app`)"))
            .replace("__SHOTS__", shots_block())
            .replace("__BANNER__", banner_line()))
    readme.write_text(text, encoding="utf-8")
    (ROOT / "docs" / "PROJECT_DETAILS.md").write_text(PROJECT_DETAILS, encoding="utf-8")
    print("wrote docs/PROJECT_DETAILS.md")
    print("wrote README.md")

    arch = ROOT / "docs" / "ARCHITECTURE.md"
    if arch.exists():
        t = arch.read_text(encoding="utf-8")
        arch.write_text(t.replace("# Architecture (Phase 1 view)", "# Architecture", 1), encoding="utf-8")
        put(arch, ARCH_BLOCK, "<!-- phase7:begin -->", "<!-- phase7:end -->", after_first_line=True)
    put(ROOT / "docs" / "DATA_AND_ASSUMPTIONS.md", DATA_BLOCK, "<!-- phase7:begin -->", "<!-- phase7:end -->",
        after_first_line=True)
    put(ROOT / "Makefile", MAKE_BLOCK, "# phase7:begin", "# phase7:end")

    static = {
        "docs/DEMO_SCRIPT.md": [("Numbers on our own held-out split because the organizers' set was not available:",
                                 "Numbers on our own held-out split of public PhishTank and Tranco data, since no dataset is provided:")],
        "docs/LICENSES_AND_DISCLOSURES.md": [("| Organizers' common labelled test set | organizers | official numbers | not available to us yet; never tuned on |",
                                              "| Organizers' common labelled test set | organizers | none | the organizers confirmed they provide no dataset |")],
        "docs/SUBMISSION_CHECKLIST.md": [
            ("- [ ] Is the common labelled test set available? Format and where to get it.\n", ""),
            ("- [ ] If the organizers' test set arrives: copy it to `data/test_set/`, run `make eval`, do not tune on it.\n", "")],
    }
    for rel, pairs in static.items():
        fp = ROOT / rel
        if fp.exists():
            t = fp.read_text(encoding="utf-8")
            for a, b in pairs:
                t = t.replace(a, b)
            fp.write_text(t, encoding="utf-8")
            print("checked", rel)

    req = ROOT / "requirements.txt"
    lines = req.read_text(encoding="utf-8").splitlines()
    out = []
    for ln in lines:
        if ln.startswith("PyMuPDF"):
            out.append("# PyMuPDF (AGPL-3.0) is optional now: see requirements-optional.txt")
        else:
            out.append(ln)
    req.write_text("\n".join(out) + "\n", encoding="utf-8")
    print("updated requirements.txt")


if __name__ == "__main__":
    main()
