"""Main model: URL-lexical classifier (URL text only).

Random Forest first, then XGBoost / LightGBM for comparison. Probabilities are calibrated;
the decision threshold and the winning model family are chosen on VALIDATION only.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score

from . import settings as S
from .features import MODEL_FEATURES, feature_vector


def featurize(urls: List[str], names: Optional[List[str]] = None) -> np.ndarray:
    return np.asarray([feature_vector(u, names) for u in urls], dtype=float)


def _make_rf(seed: int):
    return RandomForestClassifier(n_estimators=200, min_samples_leaf=3, n_jobs=-1, random_state=seed,
                                  class_weight="balanced_subsample")


def _make_xgb(seed: int):
    from xgboost import XGBClassifier
    return XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.8, colsample_bytree=0.8,
                         eval_metric="logloss", n_jobs=-1, random_state=seed)


def _make_lgbm(seed: int):
    from lightgbm import LGBMClassifier
    return LGBMClassifier(n_estimators=300, num_leaves=63, learning_rate=0.1, subsample=0.8, subsample_freq=1,
                          colsample_bytree=0.8, random_state=seed, n_jobs=-1, verbose=-1)


def _make_hgb(seed: int):
    # scikit-learn's own gradient boosting. Ships its own OpenMP, so it works where libomp is missing.
    from sklearn.ensemble import HistGradientBoostingClassifier
    return HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, max_leaf_nodes=31, random_state=seed)


FAMILIES = {"random_forest": _make_rf, "hist_gradient_boosting": _make_hgb, "xgboost": _make_xgb, "lightgbm": _make_lgbm}


def fit_calibrated(family: str, X: np.ndarray, y: np.ndarray, seed: int = S.SEED):
    """Fit one calibrated model. Raises if the optional package is missing or broken."""
    base = FAMILIES[family](seed)
    # ensemble=False keeps one fitted estimator (smaller file); calibration uses internal 3-fold CV on TRAIN only.
    model = CalibratedClassifierCV(base, method=S.CALIBRATION_METHOD, cv=3, ensemble=False)
    model.fit(X, y)
    return model


def feature_importances(model, names: List[str]) -> Dict[str, float]:
    est = model.calibrated_classifiers_[0].estimator
    imp = np.asarray(getattr(est, "feature_importances_", np.zeros(len(names))), dtype=float)
    total = imp.sum()
    imp = imp / total if total else imp
    return {n: float(v) for n, v in zip(names, imp)}


def train_all_families(X_train, y_train, X_val, y_val, seed: int = S.SEED) -> Tuple[Dict[str, object], Dict[str, Dict]]:
    """Train every available family. Returns (models, info). A family that cannot import is
    recorded as skipped with the reason, and the pipeline carries on."""
    models, info = {}, {}
    for fam in FAMILIES:
        try:
            m = fit_calibrated(fam, X_train, y_train, seed)
            p = m.predict_proba(X_val)[:, 1]
            models[fam] = m
            info[fam] = {"status": "trained", "val_pr_auc": float(average_precision_score(y_val, p))}
        except Exception as exc:  # ImportError, OSError (missing libomp), XGBoostError, ...
            info[fam] = {"status": "skipped", "reason": f"{type(exc).__name__}: {str(exc)[:160]}"}
    return models, info


def select_best(models: Dict[str, object], info: Dict[str, Dict]) -> str:
    """Highest validation PR-AUC wins; random forest keeps the tie (simpler, first choice)."""
    best, best_score = None, -1.0
    for fam in FAMILIES:  # insertion order puts random_forest first
        if fam in models and info[fam]["val_pr_auc"] > best_score + 1e-4:
            best, best_score = fam, info[fam]["val_pr_auc"]
    if best is None:
        raise RuntimeError("No URL model could be trained.")
    return best
