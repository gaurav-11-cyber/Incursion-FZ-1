"""Metrics and threshold choice. Thresholds are ONLY ever chosen on validation data."""
from __future__ import annotations

from typing import Dict, Optional, Sequence

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve


def confusion_counts(y_true: Sequence[int], scores: Sequence[float], threshold: float) -> Dict[str, int]:
    y = np.asarray(y_true).astype(int)
    pred = (np.asarray(scores) >= threshold).astype(int)
    return {
        "tp": int(((pred == 1) & (y == 1)).sum()),
        "fp": int(((pred == 1) & (y == 0)).sum()),
        "tn": int(((pred == 0) & (y == 0)).sum()),
        "fn": int(((pred == 0) & (y == 1)).sum()),
    }


def _div(a: float, b: float) -> float:
    return float(a / b) if b else 0.0


def precision_at_prevalence(recall: float, fpr: float, prevalence: float) -> float:
    """Precision if only `prevalence` of real traffic were phishing (accuracy alone misleads
    when most mail is safe). Uses the measured recall and FPR."""
    tp, fp = recall * prevalence, fpr * (1 - prevalence)
    return _div(tp, tp + fp)


def evaluate(y_true: Sequence[int], scores: Sequence[float], threshold: float) -> Dict:
    y = np.asarray(y_true).astype(int)
    s = np.asarray(scores, dtype=float)
    c = confusion_counts(y, s, threshold)
    precision = _div(c["tp"], c["tp"] + c["fp"])
    recall = _div(c["tp"], c["tp"] + c["fn"])
    fpr = _div(c["fp"], c["fp"] + c["tn"])
    both = len(set(y.tolist())) == 2
    return {
        "threshold": float(threshold),
        "n": int(len(y)),
        "class_balance": {"phish": int(y.sum()), "benign": int((1 - y).sum()),
                          "phish_share": _div(int(y.sum()), len(y))},
        "confusion_matrix": c,
        "precision": precision,
        "recall": recall,
        "false_positive_rate": fpr,
        "f1": _div(2 * precision * recall, precision + recall),
        "accuracy": _div(c["tp"] + c["tn"], len(y)),
        "roc_auc": float(roc_auc_score(y, s)) if both else None,
        "pr_auc": float(average_precision_score(y, s)) if both else None,
        "precision_if_1pct_phish": precision_at_prevalence(recall, fpr, 0.01),
        "precision_if_10pct_phish": precision_at_prevalence(recall, fpr, 0.10),
    }


def pick_threshold(y_val: Sequence[int], scores_val: Sequence[float], fpr_cap: Optional[float] = 0.02) -> float:
    """Best-F1 threshold on VALIDATION data, among thresholds whose validation FPR <= fpr_cap.
    If none qualifies, fall back to the best F1 overall."""
    y = np.asarray(y_val).astype(int)
    s = np.asarray(scores_val, dtype=float)
    P, N = int(y.sum()), int((1 - y).sum())
    if P == 0 or N == 0:
        return 0.5
    fpr, tpr, thr = roc_curve(y, s)
    keep = np.isfinite(thr)
    fpr, tpr, thr = fpr[keep], tpr[keep], thr[keep]
    tp, fp = tpr * P, fpr * N
    f1 = 2 * tp / np.maximum(2 * tp + fp + (P - tp), 1e-12)
    ok = fpr <= fpr_cap if fpr_cap is not None else np.ones_like(fpr, dtype=bool)
    pool = np.where(ok)[0] if ok.any() else np.arange(len(thr))
    best = pool[np.argmax(f1[pool])]
    return float(thr[best])
