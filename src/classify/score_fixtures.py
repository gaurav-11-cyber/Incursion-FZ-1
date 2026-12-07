"""Score every fixture message with the trained models and print a table (defanged).

    python -m src.classify.score_fixtures
    python -m src.classify.score_fixtures --dir data/fixtures/emails

Uses Phase 1 ingest_file(path) -> (ParsedEmail, links). Offline only. The fixture `label` is shown
only so YOU can compare; it is never given to a model. A message counts as flagged when any of its
links is flagged.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from . import settings as S
from .scoring import LinkScorer


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(S.REPO_ROOT / "data" / "fixtures" / "emails"))
    ap.add_argument("--models-dir", default=str(S.MODELS_DIR))
    args = ap.parse_args(argv)

    from src.ingest import ingest_file  # Phase 1
    scorer = LinkScorer(Path(args.models_dir))
    files = sorted(p for p in Path(args.dir).iterdir() if p.suffix.lower() in {".eml", ".json"})
    print(f"flag threshold (chosen on validation): {scorer.threshold:.3f}\n")
    print(f"{'msg':9s} {'label(not used)':15s} {'url':>5s} {'text':>5s} {'final':>5s} flag  link / reasons")
    rows = []
    for f in files:
        parsed, links = ingest_file(f)
        msg = getattr(parsed, "message", parsed)
        label = str(getattr(msg, "label", None) or "-")
        scores = scorer.score_message(parsed, links)
        if not scores:
            print(f"{f.stem[:9]:9s} {label:15s}  (no URL link to score)")
            continue
        for s in scores:
            t = "  -  " if s.text_score is None else f"{s.text_score:5.2f}"
            print(f"{s.msg_id[:9]:9s} {label:15s} {s.url_score:5.2f} {t} {s.final_score:5.2f} "
                  f"{'YES ' if scorer.is_flagged(s.final_score) else 'no  '}  {s.url}\n{'':53s}{'; '.join(s.top_reasons)}")
        rows.append((f.stem, label, max(s.final_score for s in scores)))

    print("\nPer message (flagged if any link is flagged):")
    tp = fp = tn = fn = 0
    for name, label, top in rows:
        flagged = scorer.is_flagged(top)
        is_phish = label.lower().startswith("phish")
        known = label != "-"
        verdict = "" if not known else ("ok" if flagged == is_phish else ("MISSED" if is_phish else "FALSE ALARM"))
        print(f"  {name:9s} {label:15s} top score {top:.2f}  {'flagged' if flagged else 'clean  '}  {verdict}")
        if known:
            tp += flagged and is_phish; fp += flagged and not is_phish
            tn += (not flagged) and (not is_phish); fn += (not flagged) and is_phish
    if tp + fp + tn + fn:
        print(f"\nFixture check (12 hand-built messages, not a benchmark): TP={tp} FP={fp} TN={tn} FN={fn}")


if __name__ == "__main__":
    main()
