"""Add the analyst-feedback targets, ignore rules and notes. Safe to run more than once."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MAKE = """.PHONY: feedback-cache feedback-demo feedback-retrain feedback-reset

feedback-cache:    ## build the numeric feature cache once (needs data/raw)
	python -m src.feedback cache

feedback-demo:     ## load the 3 prepared analyst labels
	python -m src.feedback demo

feedback-retrain:  ## refit the link model with the labels and print before/after
	python -m src.feedback retrain

feedback-reset:    ## delete labels, refit model and saved comparison
	python -m src.feedback reset"""

IGNORE = """data/feedback/
models/feedback/
"""

README = """## Bonus: analyst feedback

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
excludes them. The dashboard now has seven pages."""

DATA = """## Analyst feedback (Phase 6)

- Code: `src/feedback/`. Labels are stored per link target (defanged on screen) in `data/feedback/feedback.jsonl`
  (git-ignored). A shortener is labelled against its local mock destination; nothing is ever fetched.
- `data/eval_cache/url_features.npz` holds numbers only (no URLs), derived from the same PhishTank/Tranco split used in
  Phase 2, saved as float64. `python -m src.feedback cache` checks that it reproduces the saved held-out report.
- Refit: training rows plus labels (weight 20), isotonic calibration, thresholds from validation only. The text-model
  weight is kept. The label field is never a model input.
- Results are a demonstration of the mechanism on a few labels, not evidence of general improvement."""

ARCH = """## Feedback loop (Phase 6)

`src/feedback/` (store, cache, retrain, compare) is used by the dashboard and a small command line. It reads the base
models and writes only to `models/feedback/`. No shared data shape changed."""


def put(path: Path, body: str, begin: str, end: str, comment: bool = False) -> None:
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    block = f"{begin}\n{body}\n{end}"
    if begin in text and end in text:
        head, rest = text.split(begin, 1)
        text = head + block + rest.split(end, 1)[1]
    else:
        text = text.rstrip("\n") + "\n\n" + block + "\n"
    path.write_text(text, encoding="utf-8")
    print("updated", path.relative_to(ROOT))


if __name__ == "__main__":
    h = ("<!-- phase6d:begin -->", "<!-- phase6d:end -->")
    put(ROOT / "Makefile", MAKE, "# phase6:begin", "# phase6:end")
    put(ROOT / ".gitignore", IGNORE, "# phase6:begin", "# phase6:end")
    put(ROOT / "README.md", README, *h)
    put(ROOT / "docs" / "DATA_AND_ASSUMPTIONS.md", DATA, *h)
    put(ROOT / "docs" / "ARCHITECTURE.md", ARCH, *h)
    r = ROOT / "README.md"
    t = r.read_text(encoding="utf-8")
    t = t.replace("The dashboard has six pages", "The dashboard has seven pages")
    r.write_text(t, encoding="utf-8")
