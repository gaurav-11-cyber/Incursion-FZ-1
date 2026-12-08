from __future__ import annotations

import argparse
import json
from pathlib import Path

from .config import CorrelateConfig
from .engine import Correlator
from .io import OUT_DIR, load_alerts, load_events, load_link_scores, load_messages, write_jsonl


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Phase 4: join phishing emails and login anomalies into incidents")
    ap.add_argument("--scores", type=Path, help="LinkScore JSON/JSONL (default: auto-detect)")
    ap.add_argument("--threshold", type=float, help="Phase 2 scorer.threshold if not stored with the scores")
    ap.add_argument("--show", default="inc-1", help="incident id to print in full")
    args = ap.parse_args(argv)

    events, alerts = load_events(), load_alerts()
    messages = load_messages()
    scores, thr = load_link_scores(args.scores, args.threshold)

    result = Correlator(events, alerts, CorrelateConfig()).correlate(messages, scores)
    write_jsonl(OUT_DIR / "incidents.jsonl", result["incidents"])
    write_jsonl(OUT_DIR / "standalone_alerts.jsonl", result["standalone_alerts"])

    st = result["stats"]
    print(f"messages={len(messages)} link_scores={len(scores)} threshold={thr} events={len(events)} "
          f"login_alerts={st['login_alerts']} chains={st['chains']}")
    print(f"raw alerts {st['raw_alerts']} -> {st['incidents']} incidents + {st['standalone']} standalone "
          f"(reduction {st['alert_reduction']}x)")
    for inc in result["incidents"]:
        print(f"  {inc['incident_id']} {inc['user']} {inc['severity']} conf={inc['confidence']} "
              f"msgs={inc['evidence']['msg_ids']} alerts={inc['alerts']}")
    shown = next((i for i in result["incidents"] if i["incident_id"] == args.show), None)
    if shown:
        print()
        print(json.dumps({k: v for k, v in shown.items() if k != "evidence"}, indent=2, default=str))
    print(f"\nwrote {OUT_DIR / 'incidents.jsonl'} and {OUT_DIR / 'standalone_alerts.jsonl'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
