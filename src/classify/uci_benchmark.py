"""Benchmark model on the UCI Phishing Websites dataset (second model, NOT used in live scoring).

The UCI columns are pre-computed PAGE features (SSL state, page behaviour, domain age...). They
cannot be computed from a QR link without visiting the site, which the safety rules forbid. So
this model only shows how a page-feature classifier performs on a public benchmark, for comparison
with our URL-only model. It never scores a real link.
"""
from __future__ import annotations

from typing import Dict

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from . import settings as S
from .data import load_uci_arff
from .metrics import evaluate, pick_threshold


def run_uci_benchmark(path=S.UCI_ARFF, seed: int = S.SEED) -> Dict:
    X, y = load_uci_arff(path)
    X_tr, X_tmp, y_tr, y_tmp = train_test_split(X, y, test_size=0.30, random_state=seed, stratify=y)
    X_val, X_te, y_val, y_te = train_test_split(X_tmp, y_tmp, test_size=0.50, random_state=seed, stratify=y_tmp)
    rf = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, n_jobs=-1, random_state=seed)
    rf.fit(X_tr.values, y_tr)
    thr = pick_threshold(y_val, rf.predict_proba(X_val.values)[:, 1], S.FPR_CAP)
    p_te = rf.predict_proba(X_te.values)[:, 1]
    top = sorted(zip(X.columns, rf.feature_importances_), key=lambda t: -t[1])[:5]
    return {
        "dataset": "UCI Phishing Websites (deduplicated rows)",
        "rows": int(len(X)), "features": int(X.shape[1]),
        "split": {"train": len(X_tr), "val": len(X_val), "test": len(X_te)},
        "test": evaluate(y_te, p_te, thr),
        "top_features": [(n, round(float(v), 4)) for n, v in top],
        "note": "Page-feature benchmark only. Not usable on QR links without visiting the site.",
    }, rf
