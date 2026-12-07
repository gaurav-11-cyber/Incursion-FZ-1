"""Text model: TF-IDF + logistic regression on message wording (urgency, account threats).

Training text comes from data/raw/email_text/messages.csv if you add one (columns text,label);
otherwise a SYNTHETIC wording corpus is used. Synthetic wording is far easier than real mail, so
the measured text score is optimistic. The final-score weight stays capped so it can never
outweigh the URL model.
"""
from __future__ import annotations

from typing import List, Tuple

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from . import settings as S


def build_text_pipeline(seed: int = S.SEED) -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True, lowercase=True, stop_words=None)),
        ("lr", LogisticRegression(C=2.0, max_iter=1000, random_state=seed, class_weight="balanced")),
    ])


def text_reasons(pipe: Pipeline, text: str, k: int = 3) -> List[str]:
    """Words that pushed this message toward 'phishing' (highest positive weight x tf-idf)."""
    vec, lr = pipe.named_steps["tfidf"], pipe.named_steps["lr"]
    x = vec.transform([text])
    if x.nnz == 0:
        return []
    contrib = x.multiply(lr.coef_[0]).tocoo()
    pairs = sorted(zip(contrib.data, contrib.col), reverse=True)
    vocab = vec.get_feature_names_out()
    words: List[str] = []
    for v, c in pairs:
        if v <= 0 or len(words) >= k:
            break
        w = vocab[c]
        if not any(w in o or o in w for o in words):  # skip "account" next to "your account"
            words.append(w)
    return words


def predict_text(pipe: Pipeline, texts: List[str]) -> np.ndarray:
    return pipe.predict_proba(texts)[:, 1]


def split_text(rows: List[Tuple[str, int]], seed: int = S.SEED):
    """70/15/15 split of (text,label) rows, shuffled with a fixed seed."""
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(rows))
    n = len(rows)
    a, b = int(0.70 * n), int(0.85 * n)
    pick = lambda ids: ([rows[i][0] for i in ids], np.array([rows[i][1] for i in ids]))
    return pick(idx[:a]), pick(idx[a:b]), pick(idx[b:])
