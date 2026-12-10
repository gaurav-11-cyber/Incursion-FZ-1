"""Small, dependency-free metric helpers (formulas from the project PDF).

Precision = TP/(TP+FP)   Recall = TP/(TP+FN)   FPR = FP/(FP+TN)
Undefined ratios (empty denominator) are reported as None, never as 0.
"""
from __future__ import annotations

import statistics
from typing import Iterable, Sequence


def _r(x, nd: int = 4):
    return None if x is None else round(float(x), nd)


def _div(a, b):
    return None if not b else a / b


def confusion_metrics(y_true: Sequence[int], y_pred: Sequence[int]) -> dict:
    tp = fp = tn = fn = 0
    for t, p in zip(y_true, y_pred):
        t, p = int(bool(t)), int(bool(p))
        if t and p:
            tp += 1
        elif p and not t:
            fp += 1
        elif t and not p:
            fn += 1
        else:
            tn += 1
    n = tp + fp + tn + fn
    pos, neg = tp + fn, tn + fp
    return {
        "n": n,
        "class_balance": {"phish": pos, "benign": neg, "phish_share": _r(_div(pos, n))},
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": _r(_div(tp, tp + fp)),
        "recall": _r(_div(tp, tp + fn)),
        "false_positive_rate": _r(_div(fp, fp + tn)),
        "accuracy": _r(_div(tp + tn, n)),
    }


def quantile(xs: Sequence[float], p: float) -> float:
    s = sorted(xs)
    return s[min(len(s) - 1, int(round(p * (len(s) - 1))))]


def summarize_ms(samples: Iterable[float]) -> dict:
    xs = [float(x) for x in samples]
    if not xs:
        return {"n": 0, "median": None, "p95": None, "mean": None, "min": None, "max": None}
    return {
        "n": len(xs),
        "median": round(statistics.median(xs), 3),
        "p95": round(quantile(xs, 0.95), 3),
        "mean": round(statistics.fmean(xs), 3),
        "min": round(min(xs), 3),
        "max": round(max(xs), 3),
    }
