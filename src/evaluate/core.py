"""Collect every number the problem statement asks for into one dictionary.

Everything is offline. Output is a set of risk scores for analyst review, not proof of anything.
"""
from __future__ import annotations

import json
import platform
import random
import time
from datetime import datetime, timezone

from .context import (QR_SOURCES, REPORT_DIR, Context, best_score_dict, build_context,
                      incident_msg_ids)
from .metrics import confusion_metrics, summarize_ms
from . import testset

SEED = 42

# dotted paths that must exist (and not be None) in a finished summary
REQUIRED_KEYS = [
    "headline.precision", "headline.recall", "headline.false_positive_rate",
    "headline.evaluation_set",
    "headline.correlation_accuracy", "headline.grouping_accuracy",
    "headline.latency_median_ms", "headline.latency_p95_ms",
    "headline.alert_reduction_in_incidents", "headline.alert_reduction_whole_dataset",
    "classification.fixtures.baselines.silo_scanner",
    "classification.fixtures.baselines.rule_only",
    "classification.fixtures.baselines.full_pipeline",
    "classification.fixtures.by_channel",
    "classification.fixtures.class_balance",
    "classification.fixtures.confusion_matrix",
    "correlation.correlation_accuracy", "correlation.grouping_accuracy",
    "latency.end_to_end.median", "latency.end_to_end.p95",
    "alert_reduction.in_incidents", "alert_reduction.whole_dataset",
]


def _dig(d, path):
    for k in path.split("."):
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def missing_required(summary: dict) -> list:
    return [k for k in REQUIRED_KEYS if _dig(summary, k) is None]


# ---------------------------------------------------------------- held-out URL split (Phase 2)
_KEEP = ("threshold", "n", "class_balance", "confusion_matrix", "precision", "recall",
         "false_positive_rate", "f1", "accuracy", "roc_auc", "pr_auc",
         "precision_if_1pct_phish", "precision_if_10pct_phish")


def heldout_from_phase2() -> dict | None:
    p = REPORT_DIR / "phase2_metrics.json"
    if not p.exists():
        return None
    d = json.loads(p.read_text())
    pick = lambda blk: {k: blk.get(k) for k in _KEEP}
    fam = d.get("meta", {}).get("url_model_family")
    out = {
        "source": "reports/phase2_metrics.json (test split, scored once after the threshold was fixed on validation)",
        "seed": d.get("meta", {}).get("seed"),
        "split_rows": d.get("meta", {}).get("train_rows"),
        "data_source": d.get("meta", {}).get("data_source"),
        "text_source": d.get("meta", {}).get("text_source"),
        "final_score": pick(d["final_score"]["test"]),
        "url_model_only": pick(d["url_models"][fam]["test"]) if fam in d.get("url_models", {}) else None,
        "url_model_family": fam,
        "rule_baseline": pick(d["rule_baseline"]["test"]),
        "uci_benchmark": pick(d["uci_benchmark"]["test"]) if "uci_benchmark" in d else None,
    }
    return out


# ---------------------------------------------------------------- the 12 fixtures
def fixtures_block(ctx: Context) -> dict:
    thr, rthr = ctx.threshold, ctx.rule_threshold
    in_inc = set()
    for inc in ctx.result.get("incidents", []):
        in_inc |= incident_msg_ids(inc)

    rows = []
    for f in ctx.fixtures:
        full = max((s.final_score for s in f.scores), default=0.0)
        silo = max((s.final_score for s in f.silo_scores), default=0.0)
        rule = max((r["score"] for r in f.rule_scores), default=0.0)
        rows.append({
            "msg_id": f.msg_id, "label": f.label, "label_source": f.label_source, "truth": f.truth,
            "channel": f.channel,
            "n_links": len(f.links), "n_plain_links": sum(1 for l in f.links if l.source not in QR_SOURCES),
            "n_qr_links": sum(1 for l in f.links if l.source in QR_SOURCES),
            "silo_score": round(silo, 4), "silo_flagged": silo >= thr and bool(f.silo_scores),
            "rule_score": round(rule, 4), "rule_flagged": rule >= rthr and bool(f.rule_scores),
            "full_score": round(full, 4), "full_flagged": full >= thr and bool(f.scores),
            "in_incident": f.msg_id in in_inc,
            "pipeline_flagged": (full >= thr and bool(f.scores)) or f.msg_id in in_inc,
        })

    systems = {
        "silo_scanner": "silo_flagged",
        "rule_only": "rule_flagged",
        "full_classifier": "full_flagged",
        "full_pipeline": "pipeline_flagged",
    }
    truth = [r["truth"] for r in rows]
    baselines = {k: confusion_metrics(truth, [int(r[col]) for r in rows]) for k, col in systems.items()}
    by_channel = {}
    for ch in ("qr", "plain"):
        sub = [r for r in rows if r["channel"] == ch]
        if sub:
            by_channel[ch] = {k: confusion_metrics([r["truth"] for r in sub], [int(r[col]) for r in sub])
                              for k, col in systems.items()}
    qr_phish = [r for r in rows if r["truth"] and r["channel"] == "qr"]
    missed_silo = [r["msg_id"] for r in qr_phish if not r["silo_flagged"]]
    caught_full = [r["msg_id"] for r in qr_phish if r["pipeline_flagged"]]
    return {
        "n": len(rows),
        "class_balance": baselines["full_pipeline"]["class_balance"],
        "confusion_matrix": baselines["full_pipeline"]["confusion_matrix"],
        "threshold": thr, "rule_threshold": rthr,
        "baselines": baselines, "by_channel": by_channel,
        "qr_phish_total": len(qr_phish),
        "qr_phish_missed_by_silo": {"count": len(missed_silo), "msg_ids": missed_silo},
        "qr_phish_caught_by_pipeline": {"count": len(caught_full), "msg_ids": caught_full},
        "per_message": rows,
        "label_fallbacks_used": sum(1 for r in rows if r["label_source"] == "fallback"),
    }


# ---------------------------------------------------------------- correlation + alert reduction
def correlation_block(ctx: Context) -> tuple:
    from src.correlate.evaluate import evaluate as corr_evaluate
    ev = corr_evaluate(ctx.result, ctx.messages, ctx.gt, ctx.events, ctx.alerts)
    m = dict(ev["metrics"])
    m.pop("latency", None)  # Phase 4 timed the correlation stage only; Phase 5 reports end-to-end
    in_alerts = sum(len(i.get("alerts", [])) for i in ctx.result.get("incidents", []))
    n_inc = len(ctx.result.get("incidents", []))
    reduction = {
        "in_incidents": {"alerts": in_alerts, "incidents": n_inc,
                         "ratio": round(in_alerts / n_inc, 2) if n_inc else None,
                         "text": f"{in_alerts} alerts -> {n_inc} incidents"
                                 + (f" ({in_alerts / n_inc:.1f}x)" if n_inc else "")},
        "whole_dataset": {"raw_alerts": m.get("raw_alerts"), "incidents": m.get("incidents"),
                          "standalone": m.get("standalone"), "ratio": m.get("alert_reduction"),
                          "note": "raw alerts / (incidents + standalone alerts); most login alerts are unrelated "
                                  "to any email, so the whole-dataset ratio is small by design"},
    }
    return {"metrics": m, "per_message": ev.get("per_message"), "per_incident": ev.get("per_incident")}, reduction


# ---------------------------------------------------------------- end-to-end latency
def latency_block(ctx: Context, runs: int, progress=None, budget_s: float = 60.0) -> dict:
    from src.correlate import Correlator
    from src.ingest import ingest_file

    corr = Correlator(ctx.events, ctx.alerts, ctx.cfg)  # built once, like the models
    scorer, thr = ctx.scorer, ctx.threshold
    paths = [f.path for f in ctx.fixtures]

    def one(path):
        t0 = time.perf_counter()
        parsed, links = ingest_file(path)
        t1 = time.perf_counter()
        ls = scorer.score_message(parsed, links)
        t2 = time.perf_counter()
        sc = best_score_dict(ls, thr)
        mid = parsed.message.id
        corr.correlate({mid: ctx.messages[mid]}, {mid: sc} if sc else {})
        t3 = time.perf_counter()
        return (t1 - t0) * 1000, (t2 - t1) * 1000, (t3 - t2) * 1000, (t3 - t0) * 1000

    say = progress or (lambda _m: None)
    t_start = time.perf_counter()
    for i, p in enumerate(paths, 1):        # one warm-up pass, discarded (first QR decode is slower)
        one(p)
        say(f"latency warm-up {i}/{len(paths)}")
    ing, sco, cor, tot = [], [], [], []
    done = 0
    for r in range(runs):
        for p in paths:
            a, b, c, d = one(p)
            ing.append(a); sco.append(b); cor.append(c); tot.append(d)
        done = r + 1
        say(f"latency pass {done}/{runs} done")
        if done >= 3 and time.perf_counter() - t_start > budget_s:
            say(f"time budget of {budget_s:.0f}s reached; stopping after {done} passes")
            break
    return {
        "end_to_end": summarize_ms(tot),
        "stages_ms": {"ingest_and_qr_decode": summarize_ms(ing), "classify": summarize_ms(sco),
                      "correlate": summarize_ms(cor)},
        "runs_per_message": done, "runs_requested": runs, "messages": len(paths), "samples": len(tot),
        "note": "message file in -> scored and correlated. Models and the log index are loaded once and "
                "excluded; one warm-up pass is discarded. Per-message timing, one message at a time.",
    }


# ---------------------------------------------------------------- consistency + notes
def consistency_check(ctx: Context) -> dict:
    worst = 0.0
    for f in ctx.fixtures:
        mine = best_score_dict(f.scores, ctx.threshold)
        theirs = ctx.link_scores.get(f.msg_id)
        if mine and theirs:
            worst = max(worst, abs(mine["final_score"] - float(theirs["final_score"])))
    return {"max_score_diff_vs_phase4_inputs": round(worst, 6),
            "threshold_matches": abs(ctx.threshold - float(ctx.scorer.threshold)) < 1e-12}


def build_notes(have_organizers: bool, heldout, fx: dict) -> list:
    notes = []
    if have_organizers:
        notes.append("Headline precision/recall/FPR come from the organizers' common labeled test set "
                     "(data/test_set). The threshold was fixed on our validation split; nothing was tuned on it.")
    else:
        notes.append("The organizers are not providing a dataset (public data or clearly labelled synthetic data only), "
                     "so the headline numbers come from OUR OWN held-out test split (PhishTank snapshot + Tranco, never "
                     "used for training or tuning). They are NOT comparable with other teams' numbers. If an external "
                     "labelled file is ever placed in data/test_set, make eval will use it instead.")
    if heldout:
        notes.append("The combined (URL + text) score pairs each URL with a wording drawn from a SYNTHETIC "
                     "corpus (optimistic: far easier than real mail). The URL-only row is the more honest "
                     "estimate of link-risk quality.")
        notes.append("The held-out split has about 50% phishing. In real mail phishing is rare, so use the "
                     "precision_if_1pct_phish / precision_if_10pct_phish columns before quoting precision.")
    notes.append(f"The QR vs plain-link split and the three baselines run on the {fx['n']} hand-built fixtures "
                 "only. That is a demo-sized set: it shows the QR gap, not a production rate.")
    notes.append("Fixture msg-007 (non-URL QR) counts as a negative: there is no web link to classify.")
    notes.append("Silo scanner = same classifier, but it may only read plain-text and HTML links. "
                 "Rule-only = the hand-written rules on every decoded link. Full pipeline = QR decode + "
                 "classifier + correlation (a message counts as caught if it is flagged or joined into an incident).")
    notes.append("Correlation and alert-reduction numbers use simulated logs with seeded, injected attacks. "
                 "They show the method works on known patterns, not production performance.")
    notes.append("Scores are risk indicators for analyst review, never proof that a person or account is guilty.")
    if fx.get("label_fallbacks_used"):
        notes.append(f"{fx['label_fallbacks_used']} fixture label(s) were missing in the file and filled from "
                     "LABEL_FALLBACK in src/evaluate/context.py (evaluation only, never a model input).")
    return notes


# ---------------------------------------------------------------- entry point
def run_eval(runs: int = 5, seed: int = SEED, ctx: Context | None = None, include_testset: bool = True,
             progress=None, budget_s: float = 60.0) -> dict:
    random.seed(seed)
    try:
        import numpy as np
        np.random.seed(seed)
    except Exception:
        pass
    say = progress or (lambda _m: None)
    if ctx is None:
        say("loading models, fixtures and logs (decodes every QR image once) ...")
        ctx = build_context()
    say("scoring fixtures and correlating ...")

    heldout = heldout_from_phase2()
    org = testset.run_testset(ctx.scorer, ctx.threshold) if include_testset else None
    org_ok = bool(org and org.get("available"))
    fx = fixtures_block(ctx)
    corr, reduction = correlation_block(ctx)
    say("timing message file -> incident ...")
    lat = latency_block(ctx, runs, progress=progress, budget_s=budget_s)

    if org_ok:
        head_src, head = f"organizers' common labeled test set (n={org['n']})", org
    elif heldout:
        cb = heldout["final_score"]["class_balance"]
        head_src = (f"our own held-out URL test split (n={heldout['final_score']['n']}, "
                    f"{cb['phish_share']:.0%} phishing; public PhishTank + Tranco data, no organizer set provided)")
        head = heldout["final_score"]
    else:
        head_src = f"fixtures only (n={fx['n']}) - run python -m src.classify.train for the held-out split"
        head = fx["baselines"]["full_pipeline"]

    cm = corr["metrics"]
    summary = {
        "meta": {"created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), "seed": seed,
                 "latency_runs_per_message": None, "python": platform.python_version(),
                 "organizers_test_set_used": org_ok,
                 "determinism": "All numbers except latency are deterministic (no sampling in this stage)."},
        "headline": {
            "evaluation_set": head_src,
            "precision": head.get("precision"), "recall": head.get("recall"),
            "false_positive_rate": head.get("false_positive_rate"),
            "correlation_accuracy": cm.get("correlation_accuracy"),
            "grouping_accuracy": cm.get("grouping_accuracy"),
            "latency_median_ms": lat["end_to_end"]["median"], "latency_p95_ms": lat["end_to_end"]["p95"],
            "alert_reduction_in_incidents": reduction["in_incidents"]["text"],
            "alert_reduction_whole_dataset": reduction["whole_dataset"]["ratio"],
        },
        "classification": {"organizers_test_set": org, "heldout_url_split": heldout, "fixtures": fx},
        "correlation": cm | {"per_message": corr["per_message"], "per_incident": corr["per_incident"]},
        "latency": lat,
        "alert_reduction": reduction,
        "checks": consistency_check(ctx),
        "notes": build_notes(org_ok, heldout, fx),
    }
    summary["meta"]["latency_runs_per_message"] = lat["runs_per_message"]
    summary["missing_required"] = missing_required(summary)
    return summary
