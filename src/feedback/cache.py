"""Numeric feature cache for the link model (no URLs inside).

`python -m src.feedback cache` rebuilds the SAME train / validation / test split that `python -m src.classify.train`
uses, from data/raw, and saves the feature matrices. With this file the refit and the before/after comparison run
on a clean clone that has no raw data. The test split is only ever used for the comparison, never for fitting.
It also stores a short hash of each test-split domain group, so feedback on those domains can be refused.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np

from src.classify import settings as CS

from . import settings as FS
from .store import group_hash

KEYS = ("X_train", "y_train", "X_val", "y_val", "X_test", "y_test")


def build_arrays(phish: list, benign: list, seed: int) -> dict:
    from src.classify.data import build_url_table, group_split
    from src.classify.url_model import featurize

    table = build_url_table(phish, benign, max_per_group=CS.MAX_PER_GROUP, benign_ratio=CS.BENIGN_RATIO, seed=seed)
    splits = group_split(table, seed=seed)
    out = {}
    for name, df in splits.items():
        out[f"X_{name}"] = featurize(df.url.tolist())  # float64: float32 rounding flips predictions
        out[f"y_{name}"] = df.label.to_numpy().astype(np.int8)
    out["test_groups"] = np.array(sorted({group_hash(u) for u in splits["test"].url}))
    out["seed"] = np.array([seed])
    assert not (set(splits["train"].group) & set(splits["test"].group)), "group leakage between train and test"
    return out


def save(arrays: dict, path: Path | None = None) -> Path:
    path = Path(path or FS.CACHE_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(path, **arrays)
    return path


def load(path: Path | None = None) -> dict:
    path = Path(path or FS.CACHE_FILE)
    if not path.exists():
        raise FileNotFoundError(f"{path} not found. Build it once with: python -m src.feedback cache  (needs data/raw)")
    with np.load(path) as z:
        d = {k: z[k] for k in z.files}
    return d


def test_group_set(cache: dict) -> set:
    return set(cache["test_groups"].tolist())


def build_from_raw(raw: Path, seed: int, max_phish: int | None = None, tranco_top: int = CS.TRANCO_TOP) -> dict:
    from src.classify.data import build_benign_urls, load_phishtank, load_tranco

    phish = load_phishtank(Path(raw) / "phishtank_online-valid.csv", max_rows=max_phish)
    domains = load_tranco(Path(raw) / "tranco" / "top-1m.csv", top=tranco_top)
    benign = build_benign_urls(domains, n=len(phish) * 2, seed=seed)
    return build_arrays(phish, benign, seed)


def build_synthetic(size: int, seed: int) -> dict:
    from src.classify.synthetic import synthetic_urls

    phish, benign = synthetic_urls(size, size, seed)
    return build_arrays(phish, benign, seed)
