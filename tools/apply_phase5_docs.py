"""Idempotent Phase 5 patch: Makefile targets, README run section, DATA_AND_ASSUMPTIONS metrics section,
requirements. Safe to run any number of times: each block lives between markers and is replaced in place.

    python tools/apply_phase5_docs.py
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MAKE_BEGIN, MAKE_END = "# phase5:begin", "# phase5:end"
MD_BEGIN, MD_END = "<!-- phase5:begin -->", "<!-- phase5:end -->"

MAKE_BODY = (
    ".PHONY: run eval app\n"
    "\n"
    "run:        ## Phase 1-4 pipeline: read fixtures, then build incidents\n"
    "\t$(MAKE) ingest\n"
    "\t$(MAKE) correlate\n"
    "\n"
    "eval:       ## print and save every required number (reports/eval_summary.*)\n"
    "\tpython -m src.evaluate\n"
    "\n"
    "app:        ## open the Streamlit dashboard\n"
    "\tstreamlit run app/dashboard.py\n"
)

README_BODY = """## Run it (three commands)

```
make run    # read the fixtures, decode QR codes offline, score, correlate -> data/incidents/
make eval   # print and save every required number -> reports/eval_summary.json and .md
make app    # open the dashboard; the full demo runs without touching code
```

The dashboard has six pages: Inbox & ingest, Email analysis (QR image, defanged link, score vs threshold,
silo scanner next to ours), Logs view (map and timeline with anomalies), Incident view (one timeline and the
"why was this joined" breakdown), Metrics, and Demo replay (msg-001 through ingest, score and correlate).

Safety: nothing opens a URL. QR codes are decoded from image bytes, shortened links go through a local mock
table, and links and IPs are shown defanged. Scores are risk indicators for analyst review, not proof."""

DATA_BODY = """## Evaluation and metrics (Phase 5)

`make eval` writes `reports/eval_summary.json` and `reports/eval_summary.md`. Every number comes from code
in `src/evaluate/`; only latency varies from run to run.

| Number | Measured on | Notes |
|---|---|---|
| Precision, recall, false-positive rate | The organizers' common labeled test set if `data/test_set/` holds one (adapter: `src/evaluate/testset.py`); otherwise our own held-out URL test split from Phase 2 | The threshold is fixed on our validation split. Nothing is tuned on either test set. The summary states which set was used. |
| Confusion matrix and class balance | Same set | The held-out split is about 50% phishing; real mail is not. The report adds precision at 1% and 10% phishing. |
| QR vs plain-link results and the three baselines | The 12 hand-built fixtures | Demo-sized: shows the QR gap, not a production rate. |
| Incident-correlation and grouping accuracy | Simulated logs with injected, known attacks | Shows the method on known patterns only. |
| Alert reduction | Inside incidents, and whole simulated dataset | The whole-dataset ratio is small because most login alerts are unrelated to any email. |
| Alert-processing latency | Message file in, scored and correlated out, repeated runs | Median and 95th percentile. Models and the log index are loaded once and excluded; one warm-up pass is discarded. |

Baselines:

1. Silo scanner: the same classifier, but it may read only plain-text and HTML links. It cannot see QR images.
2. Rule-only scorer: the hand-written URL rules on every decoded link.
3. Full pipeline: QR decoding, classifier and correlation. A message counts as caught if it is flagged or joined
   into an incident.

Assumptions and limits added in Phase 5:

- The combined score uses a synthetic wording corpus (optimistic), so the URL-only row is the more honest estimate.
- On the fixtures, msg-007 (a non-URL QR) counts as a negative because there is no web link to classify.
- Fixture labels are read for evaluation only and are never a model input. If a fixture file has no label,
  `LABEL_FALLBACK` in `src/evaluate/context.py` supplies it, and the report counts how many were filled that way.
- The dashboard replay re-runs msg-001 alone; it is checked against the full 12-message run.
- Outputs are risk scores for review, never proof that a person is guilty."""


def patch_block(path: Path, begin: str, end: str, body: str, comment_style: str = "md") -> str:
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    block = f"{begin}\n{body.rstrip()}\n{end}\n"
    if begin in text and end in text:
        new = re.sub(re.escape(begin) + r".*?" + re.escape(end) + r"\n?", lambda _m: block, text, flags=re.S)
    else:
        new = (text.rstrip("\n") + "\n\n" if text.strip() else "") + block
    if new == text:
        return "unchanged"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(new, encoding="utf-8")
    return "updated" if text else "created"


def patch_requirements(path: Path) -> str:
    wanted = ["streamlit>=1.30,<2", "plotly>=5.18"]
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    have = {re.split(r"[<>=!~ ;\[]", ln.strip(), maxsplit=1)[0].lower() for ln in text.splitlines() if ln.strip()}
    add = [w for w in wanted if re.split(r"[<>=!~]", w)[0].lower() not in have]
    if not add:
        return "unchanged"
    path.write_text(text.rstrip("\n") + ("\n" if text else "") + "\n".join(add) + "\n", encoding="utf-8")
    return "updated"


def main() -> int:
    print("Makefile                    ", patch_block(ROOT / "Makefile", MAKE_BEGIN, MAKE_END, MAKE_BODY))
    print("README.md                   ", patch_block(ROOT / "README.md", MD_BEGIN, MD_END, README_BODY))
    print("docs/DATA_AND_ASSUMPTIONS.md", patch_block(ROOT / "docs" / "DATA_AND_ASSUMPTIONS.md", MD_BEGIN, MD_END,
                                                     DATA_BODY))
    print("requirements.txt            ", patch_requirements(ROOT / "requirements.txt"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
