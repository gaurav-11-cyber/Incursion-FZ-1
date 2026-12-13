"""python -m src.feedback {cache|status|demo|retrain|reset}"""
from __future__ import annotations

import argparse
import json

from . import cache as C
from . import settings as FS
from . import store


def build_context_records():
    from src.evaluate.context import build_context
    ctx = build_context()
    return ctx


def run_retrain_and_compare(ctx=None, rows=None, cache=None, base_dir=None, out_dir=None, report=None, records=None,
                            reports_dir=None) -> dict:
    from src.classify.scoring import LinkScorer
    from . import compare, retrain as R

    rows = store.load() if rows is None else rows
    cache = cache or C.load()
    check = R.verify_against_report(cache, base_dir, reports_dir)
    if not check["matches"]:
        raise RuntimeError("The feature cache does not reproduce the saved held-out results "
                           f"({check}). Rebuild it with: python -m src.feedback cache")
    info = R.retrain(rows, cache, base_dir=base_dir, out_dir=out_dir)
    before = R.heldout_before(cache, base_dir)
    base = LinkScorer(base_dir) if base_dir else (ctx.scorer if ctx else LinkScorer())
    fb = LinkScorer(out_dir or FS.FEEDBACK_MODELS_DIR)
    if records is None:
        records = (ctx or build_context_records()).fixtures
    rep = compare.run(records, base, fb, rows, before, info["heldout_after"], info)
    rep["cache_check"] = check
    out = report or FS.REPORT_FILE
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep, indent=2, default=float) + "\n", encoding="utf-8")
    return rep


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.feedback")
    ap.add_argument("command", choices=["cache", "status", "demo", "retrain", "reset"])
    ap.add_argument("--synthetic", action="store_true", help="cache: build from synthetic URLs (tests only)")
    ap.add_argument("--synthetic-size", type=int, default=4000)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args(argv)

    if args.command == "cache":
        arrays = C.build_synthetic(args.synthetic_size, args.seed) if args.synthetic else C.build_from_raw(FS.ROOT / "data" / "raw", args.seed)
        path = C.save(arrays)
        if not args.synthetic:
            from . import retrain as R
            chk = R.verify_against_report(C.load(path))
            print("cache reproduces the saved held-out report:", "YES" if chk["matches"] else f"NO {chk}")
        sizes = {k: int(len(arrays[k])) for k in C.KEYS if k.startswith("y_")}
        print(f"saved {path} ({path.stat().st_size / 1e6:.1f} MB) rows {sizes}, {len(arrays['test_groups'])} test groups hashed")
    elif args.command == "status":
        rows = store.load()
        print(f"{len(rows)} feedback items in {FS.FEEDBACK_FILE}")
        for r in rows:
            print(f"  {r['verdict']:5s} {r['msg_id']}  {r['link_defanged']}")
        print("refit model:", "present" if (FS.FEEDBACK_MODELS_DIR / "url_model.joblib").exists() else "none")
    elif args.command == "demo":
        rows = store.load_demo()
        print(f"loaded {len(rows)} prepared feedback items into {FS.FEEDBACK_FILE}")
    elif args.command == "reset":
        store.reset()
        print("feedback, refit model and saved comparison deleted; base models untouched")
    else:
        from . import compare
        rep = run_retrain_and_compare()
        print(compare.render_text(rep))
        print("saved", FS.REPORT_FILE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
