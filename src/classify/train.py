"""Train and evaluate everything in Phase 2.

    python -m src.classify.train                 # real data from data/raw/
    python -m src.classify.train --synthetic     # labelled synthetic fallback (pipeline check only)

Writes models/*.joblib, models/classifier_meta.json, reports/phase2_metrics.json and
reports/phase2_report.md. Fixed seed, so the same data gives the same numbers.
The organisers' test set is NOT used here and nothing is ever tuned on our own test split.
"""
from __future__ import annotations

import argparse
import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn

from . import settings as S
from .data import (build_benign_urls, build_url_table, group_split, load_phishtank, load_text_csv, load_tranco)
from .features import HOST_ONLY_FEATURES, MODEL_FEATURES
from .metrics import evaluate, pick_threshold
from .rules import rule_score
from .synthetic import synthetic_text_corpus, synthetic_urls
from .text_model import build_text_pipeline, predict_text, split_text
from .uci_benchmark import run_uci_benchmark
from .url_model import (feature_importances, featurize, fit_calibrated, select_best, train_all_families)


def _set_inference_jobs(model) -> None:
    """Single-row scoring is much faster without a thread pool."""
    try:
        model.calibrated_classifiers_[0].estimator.set_params(n_jobs=1)
    except Exception:
        pass


def make_pairs(url_scores, y, text_scores_by_class, mismatch: float, seed: int):
    """Pair each link with a message wording score. The LINK's label is the truth for the pair;
    with probability `mismatch` the wording comes from the other class (bland wording around a bad
    link, or alarming wording around a safe one)."""
    rng = random.Random(seed)
    t = []
    for label in y:
        cls = int(label) if rng.random() >= mismatch else 1 - int(label)
        pool = text_scores_by_class[cls]
        t.append(pool[rng.randrange(len(pool))])
    return np.asarray(url_scores, float), np.asarray(t, float)


def run(args) -> dict:
    t0 = time.time()
    seed = args.seed
    models_dir, reports_dir = Path(args.models_dir), Path(args.reports_dir)
    models_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    raw = Path(args.data_root)

    # ---------------- 1. URL data ----------------
    if args.synthetic:
        data_source = "SYNTHETIC"
        phish, benign = synthetic_urls(args.synthetic_size, args.synthetic_size, seed)
        print(f"[data] SYNTHETIC URLs: {len(phish)} phishing-like, {len(benign)} benign-like (pipeline check only)")
    else:
        data_source = "REAL (PhishTank snapshot + Tranco domains)"
        phish = load_phishtank(raw / "phishtank_online-valid.csv", max_rows=args.max_phish)
        domains = load_tranco(raw / "tranco" / "top-1m.csv", top=args.tranco_top)
        print(f"[data] PhishTank URLs loaded: {len(phish)}; Tranco domains available: {len(domains)}")
        benign = build_benign_urls(domains, n=len(phish) * 2, seed=seed)
    table = build_url_table(phish, benign, max_per_group=args.max_per_group, benign_ratio=S.BENIGN_RATIO, seed=seed)
    splits = group_split(table, seed=seed)
    for k, v in splits.items():
        print(f"[split] {k:5s} rows={len(v):6d} phish={int(v.label.sum()):6d} benign={int((1 - v.label).sum()):6d} groups={v.group.nunique()}")
    assert not (set(splits["train"].group) & set(splits["test"].group)), "group leakage between train and test"

    X = {k: featurize(v.url.tolist()) for k, v in splits.items()}
    y = {k: v.label.to_numpy() for k, v in splits.items()}

    # ---------------- 2. URL models ----------------
    models, info = train_all_families(X["train"], y["train"], X["val"], y["val"], seed)
    best = select_best(models, info)
    print(f"[url] families: " + ", ".join(f"{k}={v['status']}" for k, v in info.items()) + f" -> best: {best}")
    url_results = {}
    for fam, m in models.items():
        _set_inference_jobs(m)
        pv, pt = m.predict_proba(X["val"])[:, 1], m.predict_proba(X["test"])[:, 1]
        thr = pick_threshold(y["val"], pv, S.FPR_CAP)
        url_results[fam] = {"threshold": thr, "val": evaluate(y["val"], pv, thr), "test": evaluate(y["test"], pt, thr)}
    best_model = models[best]
    p_val = best_model.predict_proba(X["val"])[:, 1]
    p_test = best_model.predict_proba(X["test"])[:, 1]
    url_thr = url_results[best]["threshold"]
    importances = feature_importances(best_model, MODEL_FEATURES)
    if not any(importances.values()) and "random_forest" in models:  # boosted models without importances
        importances = feature_importances(models["random_forest"], MODEL_FEATURES)

    # ---------------- 3. baselines and ablation ----------------
    rule_val = np.array([rule_score(u)[0] for u in splits["val"].url])
    rule_test = np.array([rule_score(u)[0] for u in splits["test"].url])
    rule_thr = pick_threshold(y["val"], rule_val, S.FPR_CAP)
    rule_res = {"threshold": rule_thr, "val": evaluate(y["val"], rule_val, rule_thr),
                "test": evaluate(y["test"], rule_test, rule_thr)}

    host_idx = [MODEL_FEATURES.index(n) for n in HOST_ONLY_FEATURES]
    host_model = fit_calibrated("random_forest", X["train"][:, host_idx], y["train"], seed)
    hv, ht = host_model.predict_proba(X["val"][:, host_idx])[:, 1], host_model.predict_proba(X["test"][:, host_idx])[:, 1]
    host_thr = pick_threshold(y["val"], hv, S.FPR_CAP)
    host_res = {"threshold": host_thr, "val": evaluate(y["val"], hv, host_thr), "test": evaluate(y["test"], ht, host_thr)}

    # ---------------- 4. text model ----------------
    real_text = load_text_csv(raw / "email_text" / "messages.csv")
    if real_text is not None and not args.synthetic:
        rows = list(zip(real_text.text.tolist(), real_text.label.tolist()))
        text_source = f"REAL ({len(rows)} messages from email_text/messages.csv)"
    else:
        rows = synthetic_text_corpus(n_per_class=1500, seed=seed)
        text_source = "SYNTHETIC wording corpus (optimistic: far easier than real mail)"
    (tx_tr, ty_tr), (tx_va, ty_va), (tx_te, ty_te) = split_text(rows, seed)
    text_pipe = build_text_pipeline(seed).fit(tx_tr, ty_tr)
    tv, tt = predict_text(text_pipe, tx_va), predict_text(text_pipe, tx_te)
    text_thr = pick_threshold(ty_va, tv, S.FPR_CAP)
    text_res = {"source": text_source, "threshold": text_thr, "val": evaluate(ty_va, tv, text_thr),
                "test": evaluate(ty_te, tt, text_thr)}

    # ---------------- 5. final score: weights chosen on validation ----------------
    pools_val = {0: tv[ty_va == 0], 1: tv[ty_va == 1]}
    pools_test = {0: tt[ty_te == 0], 1: tt[ty_te == 1]}
    u_v, t_v = make_pairs(p_val, y["val"], pools_val, S.TEXT_MISMATCH_RATE, seed + 1)
    u_t, t_t = make_pairs(p_test, y["test"], pools_test, S.TEXT_MISMATCH_RATE, seed + 2)
    from sklearn.metrics import average_precision_score
    grid = {w: float(average_precision_score(y["val"], w * u_v + (1 - w) * t_v)) for w in S.URL_WEIGHT_GRID}
    w_best = max(S.URL_WEIGHT_GRID, key=lambda w: (round(grid[w], 4), w))  # ties -> larger URL weight
    f_val, f_test = w_best * u_v + (1 - w_best) * t_v, w_best * u_t + (1 - w_best) * t_t
    final_thr = pick_threshold(y["val"], f_val, S.FPR_CAP)
    final_res = {"url_weight": w_best, "text_weight": 1 - w_best, "val_pr_auc_by_weight": grid,
                 "threshold": final_thr, "val": evaluate(y["val"], f_val, final_thr),
                 "test": evaluate(y["test"], f_test, final_thr),
                 "pairing_note": f"Link label is the truth; wording drawn from the other class {S.TEXT_MISMATCH_RATE:.0%} of the time."}

    # ---------------- 6. UCI benchmark (second model) ----------------
    uci_res, uci_model = None, None
    uci_path = raw / "uci_phishing" / "Training Dataset.arff"
    if args.skip_uci:
        uci_res = {"status": "skipped (--skip-uci)"}
    elif uci_path.exists():
        uci_res, uci_model = run_uci_benchmark(uci_path, seed)
    else:
        uci_res = {"status": f"skipped (file not found: {uci_path})"}

    # ---------------- 7. latency of one link (features + model) ----------------
    sample = splits["test"].url.head(200).tolist()
    import time as _t
    lat = []
    for u in sample:
        a = _t.perf_counter()
        best_model.predict_proba(featurize([u]))
        lat.append((_t.perf_counter() - a) * 1000)
    latency = {"url_score_median_ms": float(np.median(lat)), "url_score_p95_ms": float(np.percentile(lat, 95)), "n": len(lat)}

    # ---------------- 8. save ----------------
    joblib.dump(best_model, models_dir / "url_model.joblib", compress=3)
    joblib.dump(text_pipe, models_dir / "text_model.joblib", compress=3)
    if uci_model is not None:
        joblib.dump(uci_model, models_dir / "uci_benchmark.joblib", compress=3)
    meta = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seed": seed, "data_source": data_source, "text_source": text_source,
        "url_model_family": best, "feature_names": MODEL_FEATURES, "feature_importances": importances,
        "url_threshold": url_thr, "text_threshold": text_thr, "url_weight": w_best,
        "final_threshold": final_thr, "shortener_uplift": S.SHORTENER_UPLIFT,
        "fpr_cap": S.FPR_CAP, "versions": {"sklearn": sklearn.__version__, "numpy": np.__version__},
        "train_rows": {k: int(len(v)) for k, v in splits.items()},
    }
    (models_dir / "classifier_meta.json").write_text(json.dumps(meta, indent=2))

    results = {
        "meta": {k: meta[k] for k in ("created_utc", "seed", "data_source", "text_source", "url_model_family", "train_rows")},
        "families": info, "url_models": url_results, "rule_baseline": rule_res, "host_only_ablation": host_res,
        "text_model": text_res, "final_score": final_res, "uci_benchmark": uci_res, "latency": latency,
        "top_feature_importances": sorted(importances.items(), key=lambda t: -t[1])[:10],
        "runtime_seconds": round(time.time() - t0, 1),
    }
    (reports_dir / "phase2_metrics.json").write_text(json.dumps(results, indent=2, default=float))
    (reports_dir / "phase2_report.md").write_text(render_report(results))
    print_summary(results)
    return results


# ---------------------------------------------------------------------------
def _row(name, ev):
    c = ev["confusion_matrix"]
    return (f"| {name} | {ev['precision']:.3f} | {ev['recall']:.3f} | {ev['false_positive_rate']:.4f} | {ev['f1']:.3f} | "
            f"{ev['pr_auc']:.3f} | {c['tp']} / {c['fp']} / {c['tn']} / {c['fn']} |")


def render_report(r: dict) -> str:
    m = r["meta"]
    banner = ""
    if m["data_source"].startswith("SYNTHETIC"):
        banner = ("> **SYNTHETIC DATA RUN. These numbers only prove the pipeline runs. They say nothing about real phishing.**\n\n")
    head = "| Model | Precision | Recall | FPR | F1 | PR-AUC | TP / FP / TN / FN |\n|---|---|---|---|---|---|---|\n"
    rows = [_row(f"URL {fam} (calibrated)", v["test"]) for fam, v in r["url_models"].items()]
    rows.append(_row("Baseline: rule-only URL scorer", r["rule_baseline"]["test"]))
    rows.append(_row("Ablation: host-only features (RF)", r["host_only_ablation"]["test"]))
    rows.append(_row("Text model (wording only)", r["text_model"]["test"]))
    rows.append(_row("Final score (URL + text)", r["final_score"]["test"]))
    best = r["url_models"][m["url_model_family"]]
    tb = best["test"]["class_balance"]
    fam_lines = "\n".join(f"- {k}: {v['status']}" + (f" (val PR-AUC {v['val_pr_auc']:.4f})" if v["status"] == "trained" else f" ({v['reason']})")
                          for k, v in r["families"].items())
    fs = r["final_score"]
    uci = r["uci_benchmark"]
    uci_txt = uci["status"] if "status" in uci else (
        f"{uci['dataset']}: {uci['rows']} rows, {uci['features']} page features. Test precision {uci['test']['precision']:.3f}, "
        f"recall {uci['test']['recall']:.3f}, FPR {uci['test']['false_positive_rate']:.4f}. Top features: "
        + ", ".join(f"{n} ({v})" for n, v in uci["top_features"]) + f". {uci['note']}")
    imp = "\n".join(f"- {n}: {v:.3f}" for n, v in r["top_feature_importances"])
    return f"""# Phase 2 report: phishing classifier

{banner}Created {m['created_utc']} · seed {m['seed']} · runtime {r['runtime_seconds']} s

**URL data:** {m['data_source']}
**Text data:** {m['text_source']}
**Rows:** {m['train_rows']}

All numbers below are on OUR held-out test split (domain-grouped, never used for tuning). They are NOT the
organisers' official numbers. Thresholds, model choice and weights were chosen on validation only.
Test class balance: {tb['phish']} phishing / {tb['benign']} benign ({tb['phish_share']:.0%} phishing). With
that balance accuracy alone misleads, so precision, recall and false-positive rate are shown.

## Test-set results

{head}{chr(10).join(rows)}

Selected URL model: **{m['url_model_family']}** (threshold {best['threshold']:.3f}, chosen on validation with FPR cap {S.FPR_CAP}).

If only 1% / 10% of real mail were phishing, the selected model's precision would be about
{best['test']['precision_if_1pct_phish']:.3f} / {best['test']['precision_if_10pct_phish']:.3f}
(computed from measured recall and FPR).

## Model families
{fam_lines}

## Final score
final = {fs['url_weight']:.2f} x url_score + {fs['text_weight']:.2f} x text_score; threshold {fs['threshold']:.3f}.
Weight picked on validation PR-AUC over the grid {S.URL_WEIGHT_GRID}. {fs['pairing_note']}
If the chosen weight sits at the top of the grid, the wording signal is adding little beyond the link.

## UCI benchmark (second model, not used in live scoring)
{uci_txt}

## What drives the URL model
{imp}

## Latency
Scoring one link (features + model): median {r['latency']['url_score_median_ms']:.2f} ms, p95 {r['latency']['url_score_p95_ms']:.2f} ms (n={r['latency']['n']}).

## Limits (also in docs/DATA_AND_ASSUMPTIONS.md)
- Benign URLs are built from Tranco DOMAINS plus generic path shapes, not real browsing URLs.
- PhishTank is a static snapshot with community labels.
- The URL model sees link text only, never the landing page.
- Scores are risk estimates for an analyst to review, not proof.
"""


def print_summary(r: dict) -> None:
    best = r["url_models"][r["meta"]["url_model_family"]]["test"]
    print("\n=== Phase 2 summary (our held-out test split) ===")
    print(f"data: {r['meta']['data_source']}")
    for name, ev in [(f"URL {r['meta']['url_model_family']}", best), ("rule-only baseline", r["rule_baseline"]["test"]),
                     ("host-only ablation", r["host_only_ablation"]["test"]), ("text model", r["text_model"]["test"]),
                     ("final (url+text)", r["final_score"]["test"])]:
        print(f"{name:22s} P={ev['precision']:.3f} R={ev['recall']:.3f} FPR={ev['false_positive_rate']:.4f} PR-AUC={ev['pr_auc']:.3f}")
    print(f"final weights: url={r['final_score']['url_weight']:.2f} text={r['final_score']['text_weight']:.2f}")
    print("report: reports/phase2_report.md  |  metrics: reports/phase2_metrics.json")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Train Phase 2 phishing classifier")
    ap.add_argument("--synthetic", action="store_true", help="use labelled synthetic data (pipeline check only)")
    ap.add_argument("--synthetic-size", type=int, default=4000)
    ap.add_argument("--data-root", default=str(S.DATA_RAW))
    ap.add_argument("--models-dir", default=str(S.MODELS_DIR))
    ap.add_argument("--reports-dir", default=str(S.REPORTS_DIR))
    ap.add_argument("--max-phish", type=int, default=None, help="cap PhishTank rows (speed)")
    ap.add_argument("--tranco-top", type=int, default=S.TRANCO_TOP)
    ap.add_argument("--max-per-group", type=int, default=S.MAX_PER_GROUP)
    ap.add_argument("--skip-uci", action="store_true")
    ap.add_argument("--seed", type=int, default=S.SEED)
    run(ap.parse_args(argv))


if __name__ == "__main__":
    main()
