"""Benign-link stress check: hand-written, ordinary-looking safe links the model must not flag.

    python -m src.classify.stress

The 75 links in data/fixtures/benign_stress.txt are text only (never opened). They are NOT used for
training, threshold choice or model choice, so this is a fair look at false alarms on safe links that
have unusual paths. Report: reports/phase6_benign_stress.json. Run it before and after retraining.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STRESS_FILE = ROOT / "data" / "fixtures" / "benign_stress.txt"
REPORT = ROOT / "reports" / "phase6_benign_stress.json"


def load_urls(path: Path = STRESS_FILE) -> list[str]:
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")]


def run(scorer=None) -> dict:
    from .scoring import LinkScorer, defang

    scorer = scorer or LinkScorer()
    thr = float(scorer.meta["url_threshold"])
    rows = []
    for url in load_urls():
        score, _ = scorer.url_score(url)
        rows.append({"url": defang(url), "url_score": round(score, 4), "flagged": score >= thr})
    flagged = [r for r in rows if r["flagged"]]
    return {
        "note": "All links here are safe, so every flag is a false alarm. Hand-written, never used for training "
                "or tuning. Small set: indicative only.",
        "url_threshold": round(thr, 4), "n": len(rows), "false_alarms": len(flagged),
        "false_alarm_rate": round(len(flagged) / len(rows), 4) if rows else None,
        "mean_score": round(sum(r["url_score"] for r in rows) / len(rows), 4) if rows else None,
        "flagged": sorted(flagged, key=lambda r: -r["url_score"]),
    }


def main() -> None:
    result = run()
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"safe links: {result['n']}  false alarms: {result['false_alarms']} "
          f"({result['false_alarm_rate']:.1%})  mean score {result['mean_score']}  "
          f"(URL threshold {result['url_threshold']})")
    for r in result["flagged"]:
        print(f"  {r['url_score']:.3f}  {r['url']}")
    print("saved", REPORT)


if __name__ == "__main__":
    main()
