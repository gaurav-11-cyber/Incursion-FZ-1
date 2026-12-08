from __future__ import annotations

import json

from .io import REPORT_DIR, write_jsonl
from .phase2_adapter import score_fixtures


def main() -> int:
    rows, thr = score_fixtures()
    write_jsonl(REPORT_DIR / "link_scores.jsonl", rows)
    (REPORT_DIR / "link_scores.meta.json").write_text(json.dumps({"threshold": thr, "source": "src.classify.scoring.LinkScorer"}, indent=2))
    flagged = sorted({r["msg_id"] for r in rows if r["final_score"] >= thr})
    print(f"wrote {len(rows)} LinkScores to {REPORT_DIR / 'link_scores.jsonl'} (threshold {thr:.3f})")
    print(f"flagged messages: {', '.join(flagged)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
