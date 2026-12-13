"""Refit the link model on (training split + analyst feedback) and save it as a separate, resettable model.

What is fitted on:  the cached TRAIN rows + the feedback rows (each counted FEEDBACK_WEIGHT times).
What is chosen on:  the cached VALIDATION rows (thresholds, same rule as src/classify/train.py).
What is only measured on: the cached TEST rows. Never fitted, never used to choose anything.
The final-score blend keeps the weight stored in models/classifier_meta.json; its threshold is re-picked on
validation exactly like training does, using the same deterministic synthetic wording scores.
"""
from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV

from src.classify import settings as CS
from src.classify.metrics import evaluate, pick_threshold
from src.classify.synthetic import synthetic_text_corpus
from src.classify.text_model import predict_text, split_text
from src.classify.train import make_pairs
from src.classify.url_model import FAMILIES, featurize

from . import settings as FS


def fit_weighted(family: str, X, y, sample_weight, seed: int):
    """Same recipe as src/classify/url_model.fit_calibrated, plus per-row weights."""
    model = CalibratedClassifierCV(FAMILIES[family](seed), method=CS.CALIBRATION_METHOD, cv=3, ensemble=False)
    model.fit(X, y, sample_weight=sample_weight)
    try:
        model.calibrated_classifiers_[0].estimator.set_params(n_jobs=1)
    except Exception:
        pass
    return model


def read_meta(models_dir: Path) -> dict:
    meta = json.loads((Path(models_dir) / "classifier_meta.json").read_text())
    if not str(meta.get("text_source", "")).startswith("SYNTHETIC"):
        raise RuntimeError("Feedback refit supports the synthetic wording corpus only (real text corpus not wired in).")
    return meta


def text_pools(models_dir: Path, seed: int):
    """Deterministic wording scores for the validation and test pairing (same as training)."""
    text_model = joblib.load(Path(models_dir) / "text_model.joblib")
    rows = synthetic_text_corpus(n_per_class=1500, seed=seed)
    (_, _), (tx_va, ty_va), (tx_te, ty_te) = split_text(rows, seed)
    tv, tt = predict_text(text_model, tx_va), predict_text(text_model, tx_te)
    return ({0: tv[ty_va == 0], 1: tv[ty_va == 1]}, {0: tt[ty_te == 0], 1: tt[ty_te == 1]})


def final_scores(p, y, pools, seed_offset: int, w: float, seed: int):
    u, t = make_pairs(p, y, pools, CS.TEXT_MISMATCH_RATE, seed + seed_offset)
    return w * u + (1 - w) * t


def heldout_report(model, cache: dict, meta: dict, pools_test, thresholds: dict) -> dict:
    """URL-only and final-score metrics on the held-out TEST rows at the given (validation-chosen) thresholds."""
    p = model.predict_proba(cache["X_test"])[:, 1]
    y = cache["y_test"]
    f = final_scores(p, y, pools_test, 2, float(meta["url_weight"]), int(meta["seed"]))
    return {"url_only": evaluate(y, p, thresholds["url"]), "final": evaluate(y, f, thresholds["final"])}


def retrain(rows: list, cache: dict, base_dir: Path | None = None, out_dir: Path | None = None,
            weight: float | None = None) -> dict:
    base_dir, out_dir = Path(base_dir or CS.MODELS_DIR), Path(out_dir or FS.FEEDBACK_MODELS_DIR)
    weight = float(FS.FEEDBACK_WEIGHT if weight is None else weight)
    if not rows:
        raise ValueError("No feedback yet. Confirm or reject at least one link first.")
    meta = read_meta(base_dir)
    seed, family, w = int(meta["seed"]), meta["url_model_family"], float(meta["url_weight"])

    X_fb = featurize([r["target"] for r in rows])
    y_fb = np.array([1 if r["verdict"] == "phish" else 0 for r in rows])
    X = np.vstack([cache["X_train"], X_fb])
    y = np.concatenate([cache["y_train"], y_fb])
    sw = np.concatenate([np.ones(len(cache["y_train"])), np.full(len(y_fb), weight)])
    model = fit_weighted(family, X, y, sw, seed)

    pools_val, pools_test = text_pools(base_dir, seed)
    p_val = model.predict_proba(cache["X_val"])[:, 1]
    url_thr = pick_threshold(cache["y_val"], p_val, CS.FPR_CAP)
    f_val = final_scores(p_val, cache["y_val"], pools_val, 1, w, seed)
    final_thr = pick_threshold(cache["y_val"], f_val, CS.FPR_CAP)
    after = heldout_report(model, cache, meta, pools_test, {"url": url_thr, "final": final_thr})

    new_meta = dict(meta)
    new_meta.update({"url_threshold": float(url_thr), "final_threshold": float(final_thr),
                     "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     "feedback": {"n_feedback": len(rows), "weight": weight,
                                  "n_phish": int(y_fb.sum()), "n_safe": int(len(y_fb) - y_fb.sum()),
                                  "base_models_dir": "models", "trained_on": "train split + feedback",
                                  "thresholds_chosen_on": "validation split"}})
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out_dir / "url_model.joblib", compress=3)
    shutil.copy(Path(base_dir) / "text_model.joblib", out_dir / "text_model.joblib")
    (out_dir / "classifier_meta.json").write_text(json.dumps(new_meta, indent=2))
    return {"meta": new_meta, "heldout_after": after, "train_rows": int(len(cache["y_train"])),
            "feedback_rows": int(len(rows)), "weight": weight, "family": family}


def heldout_before(cache: dict, base_dir: Path | None = None) -> dict:
    """The base model on the same held-out rows, at the thresholds stored with it."""
    import joblib as _jl
    base_dir = Path(base_dir or CS.MODELS_DIR)
    meta = read_meta(base_dir)
    model = _jl.load(base_dir / "url_model.joblib")
    _, pools_test = text_pools(base_dir, int(meta["seed"]))
    return heldout_report(model, cache, meta, pools_test,
                          {"url": float(meta["url_threshold"]), "final": float(meta["final_threshold"])})


def verify_against_report(cache: dict, base_dir: Path | None = None, reports_dir: Path | None = None, tol: float = 1e-6) -> dict:
    """Does the cached split reproduce the held-out numbers saved by `python -m src.classify.train`?
    If not, the cache was built from different data or code, and every 'before' number would be wrong."""
    base_dir, reports_dir = Path(base_dir or CS.MODELS_DIR), Path(reports_dir or CS.REPORTS_DIR)
    saved = json.loads((reports_dir / "phase2_metrics.json").read_text())
    fam = saved["meta"]["url_model_family"]
    want = saved["url_models"][fam]["test"]
    got = heldout_before(cache, base_dir)["url_only"]
    diffs = {k: abs(float(got[k]) - float(want[k])) for k in ("precision", "recall", "false_positive_rate")}
    return {"matches": all(d <= tol for d in diffs.values()) and int(got["n"]) == int(want["n"]), "diffs": diffs,
            "rows_cached": int(got["n"]), "rows_in_report": int(want["n"])}
