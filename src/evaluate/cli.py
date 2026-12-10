"""make eval  ->  python -m src.evaluate"""
from __future__ import annotations

import argparse
import sys
import time

from .core import run_eval
from .report import render_table, save
from .safe import defang_text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Phase 5: print and save every required evaluation number")
    ap.add_argument("--runs", type=int, default=5, help="latency passes over the fixtures (default 5)")
    ap.add_argument("--budget", type=float, default=60.0,
                    help="stop latency timing after this many seconds, once 3 passes are done (default 60)")
    ap.add_argument("--no-save", action="store_true", help="print only; do not write reports/")
    args = ap.parse_args(argv)

    t0 = time.perf_counter()

    def say(msg: str) -> None:
        print(f"[{time.perf_counter() - t0:6.1f}s] {msg}", file=sys.stderr, flush=True)

    summary = run_eval(runs=args.runs, progress=say, budget_s=args.budget)
    print(defang_text(render_table(summary)))
    if not args.no_save:
        jp, mp = save(summary)
        print(f"\nsaved {jp}\nsaved {mp}")
    return 1 if summary.get("missing_required") else 0


if __name__ == "__main__":
    sys.exit(main())
