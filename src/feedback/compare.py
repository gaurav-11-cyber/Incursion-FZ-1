"""Before / after comparison: held-out split, safe-link stress set, and the fixtures.

Fair numbers vs on-sample numbers:
  * held-out test split and the stress set were never fitted, so they show whether the refit generalises.
  * a fixture whose link received feedback WAS fitted on, so its change is shown but not counted as improvement.
"""
from __future__ import annotations

from src.classify.metrics import evaluate

from . import settings as FS
from .store import target_of


def _slim(m: dict) -> dict:
    return {k: m[k] for k in ("n", "precision", "recall", "false_positive_rate", "confusion_matrix",
                              "precision_if_1pct_phish", "threshold")}


def stress(base, fb, exclude: set) -> dict:
    from src.classify.stress import load_urls
    urls = [u for u in load_urls(FS.STRESS_FILE) if u not in exclude]
    out = {"n": len(urls), "excluded_because_they_received_feedback": len(load_urls(FS.STRESS_FILE)) - len(urls)}
    for name, sc in (("before", base), ("after", fb)):
        thr = float(sc.meta["url_threshold"])
        flagged = [u for u in urls if sc.url_score(u)[0] >= thr]
        out[name] = {"false_alarms": len(flagged), "false_alarm_rate": round(len(flagged) / len(urls), 4) if urls else None}
    return out


def fixtures(records: list, base, fb, fed_targets: set) -> dict:
    rows = []
    for f in records:
        b, a = base.score_message(f.parsed, f.links), fb.score_message(f.parsed, f.links)
        bs, as_ = max((s.final_score for s in b), default=None), max((s.final_score for s in a), default=None)
        targets = {target_of(l) for l in f.links if (l.payload_type or "url") == "url"}
        rows.append({"msg_id": f.msg_id, "truth": f.truth, "label": f.label,
                     "score_before": bs, "score_after": as_,
                     "flagged_before": bs is not None and bs >= base.threshold,
                     "flagged_after": as_ is not None and as_ >= fb.threshold,
                     "received_feedback": bool(targets & fed_targets)})
    def acc(sub, key):
        if not sub:
            return None
        return round(sum(int(r[key]) == r["truth"] for r in sub) / len(sub), 4)
    fair = [r for r in rows if not r["received_feedback"] and r["score_before"] is not None]
    allr = [r for r in rows if r["score_before"] is not None]
    return {"rows": rows,
            "fair_subset": {"n": len(fair), "correct_before": acc(fair, "flagged_before"), "correct_after": acc(fair, "flagged_after")},
            "all_with_a_link": {"n": len(allr), "correct_before": acc(allr, "flagged_before"), "correct_after": acc(allr, "flagged_after")},
            "note": "'correct' = flagged for phishing messages, not flagged for safe ones. Messages whose link received "
                    "feedback were fitted on, so only the fair subset (no feedback) measures generalisation."}


def run(records: list, base, fb, rows: list, heldout_b: dict, heldout_a: dict, retrain_info: dict) -> dict:
    fed_targets = {r["target"] for r in rows}
    return {
        "feedback": {"n": len(rows), "phish": sum(r["verdict"] == "phish" for r in rows),
                     "safe": sum(r["verdict"] == "safe" for r in rows), "weight_per_row": retrain_info["weight"],
                     "items": [{"link": r["link_defanged"], "verdict": r["verdict"], "msg_id": r["msg_id"]} for r in rows]},
        "heldout": {"n": heldout_a["final"]["n"], "before": {k: _slim(v) for k, v in heldout_b.items()},
                    "after": {k: _slim(v) for k, v in heldout_a.items()},
                    "note": "Held-out test rows are never fitted on and never used to pick thresholds."},
        "stress": stress(base, fb, fed_targets),
        "fixtures": fixtures(records, base, fb, fed_targets),
        "thresholds": {"before": {"url": base.meta["url_threshold"], "final": base.meta["final_threshold"]},
                       "after": {"url": fb.meta["url_threshold"], "final": fb.meta["final_threshold"]}},
        "caveats": ["A handful of labels cannot be expected to move a model trained on ~19,000 rows, so each label is "
                    f"weighted {retrain_info['weight']:g}x. That makes the labelled links flip easily; the held-out and "
                    "stress numbers show what happens to everything else.",
                    "Everything runs offline on prepared fixtures. Feedback is a local file and can be reset."],
    }


def pct(x) -> str:
    return "n/a" if x is None else f"{x:.4f}"


def render_text(rep: dict) -> str:
    h, s, fx = rep["heldout"], rep["stress"], rep["fixtures"]
    lines = ["Feedback: %d items (%d phishing, %d safe), each weighted %gx" % (
        rep["feedback"]["n"], rep["feedback"]["phish"], rep["feedback"]["safe"], rep["feedback"]["weight_per_row"]),
        f"\nHeld-out test split (n={h['n']}, never fitted):", f"  {'':26s} precision  recall    FPR"]
    for key, label in (("url_only", "link model"), ("final", "final score")):
        for when in ("before", "after"):
            m = h[when][key]
            lines.append(f"  {label + ' ' + when:26s} {pct(m['precision'])}    {pct(m['recall'])}    {pct(m['false_positive_rate'])}")
    lines.append(f"\nSafe-link stress set (n={s['n']}): false alarms {s['before']['false_alarms']} -> {s['after']['false_alarms']}")
    fair = fx["fair_subset"]
    lines.append(f"Fixtures without feedback (n={fair['n']}): correct {pct(fair['correct_before'])} -> {pct(fair['correct_after'])}")
    lines.append("Fixtures with feedback (fitted on, not counted as improvement):")
    for r in fx["rows"]:
        if r["received_feedback"]:
            lines.append(f"  {r['msg_id']}: score {pct(r['score_before'])} -> {pct(r['score_after'])}, "
                         f"flagged {r['flagged_before']} -> {r['flagged_after']} (truth: {'phishing' if r['truth'] else 'safe'})")
    return "\n".join(lines)
