"""Load the static datasets and build the URL training table.

All files are read from disk. Nothing here touches the network.

Known limits (also written in docs/DATA_AND_ASSUMPTIONS.md):
  * Tranco gives DOMAINS only, so benign URLs are built from domains plus a generic,
    hand-written set of benign path shapes. This is an approximation of real benign URLs.
  * PhishTank is a static snapshot; community labels can be wrong.
"""
from __future__ import annotations

import random
import re
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd

from . import brands as B
from . import settings as S
from .benign_paths import benign_path
from .features import group_key

_VALID_DOMAIN = re.compile(r"^[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?$")

# Generic benign path shapes. Some deliberately look "login-ish" or script-like so that a path
# alone does not give the answer away.
_WORDS = ["news", "sports", "weather", "travel", "recipes", "garden", "health", "science", "music",
          "movies", "books", "careers", "contact", "support", "pricing", "docs", "blog", "events",
          "gallery", "shop", "faq", "terms", "privacy", "team", "press", "help", "store", "archive"]
_BENIGN_PATHS = [
    "/", "/", "/", "/about", "/contact", "/pricing", "/login", "/signin", "/account/settings",
    "/help/{w}", "/{w}/{w2}", "/{w}/{n}", "/products/{n}", "/blog/{w}-{w2}-{y}",
    "/news/{y}/{m}/{w}-{w2}", "/search?q={w}", "/search?q={w}&page={n}", "/category/{w}/page/{n}",
    "/en/{w}", "/en-in/{w}/{w2}", "/index.html", "/{w}.html", "/{w}.php?id={n}", "/signin?next=/home",
    "/docs/{w}/{w2}/{n}", "/watch?v={w}{n}", "/wiki/{w}_{w2}", "/user/{w}{n}/profile",
]


def _fill(template: str, rng: random.Random) -> str:
    return (template.replace("{w2}", rng.choice(_WORDS)).replace("{w}", rng.choice(_WORDS))
            .replace("{n}", str(rng.randint(1, 99999))).replace("{y}", str(rng.randint(2012, 2026)))
            .replace("{m}", f"{rng.randint(1, 12):02d}"))


# ---------- loaders ----------

def load_phishtank(path: Path = S.PHISHTANK_CSV, max_rows: int | None = None) -> List[str]:
    """PhishTank 'online-valid' CSV -> list of unique http(s) URLs.
    Expected columns: phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target.
    Only the `url` column is used (plus verified/online as a filter when present)."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(path)
    df = pd.read_csv(path, dtype=str, usecols=lambda c: c in {"url", "verified", "online"})
    if "url" not in df.columns:
        raise ValueError(f"{path.name}: expected a 'url' column, found {list(df.columns)}")
    if "verified" in df.columns and (df["verified"].str.lower() == "yes").any():
        df = df[df["verified"].str.lower() == "yes"]
    if "online" in df.columns and (df["online"].str.lower() == "yes").any():
        df = df[df["online"].str.lower() == "yes"]
    urls = df["url"].dropna().str.strip()
    urls = urls[urls.str.len().between(8, 2048) & urls.str.lower().str.match(r"^https?://")]
    urls = urls.drop_duplicates()
    if max_rows:
        urls = urls.head(max_rows)
    return urls.tolist()


def load_tranco(path: Path = S.TRANCO_CSV, top: int = S.TRANCO_TOP) -> List[str]:
    """Tranco 'top-1m.csv': no header, columns rank,domain. Returns domains (lowercase)."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(path)
    df = pd.read_csv(path, header=None, names=["rank", "domain"], dtype={"domain": str}, nrows=top)
    dom = df["domain"].dropna().str.strip().str.lower()
    dom = dom[dom.map(lambda d: bool(_VALID_DOMAIN.match(d)) and "." in d)]
    dom = dom[~dom.isin(B.SHORTENERS)]  # shorteners are handled by a separate, explicit rule
    return dom.drop_duplicates().tolist()


def build_benign_urls(domains: List[str], n: int, seed: int = S.SEED, varied: bool = True) -> List[str]:
    """Turn domains into URLs by adding made-up benign paths (documented approximation).

    varied=True (default): 70% of paths come from src/classify/benign_paths.py (open vocabulary, random
    depth, ids, file endings, query strings) and 30% from the hand-written shapes above, which keep the
    login-like paths. varied=False reproduces the first version (only the hand-written shapes).
    """
    rng = random.Random(seed)
    pool = list(domains)
    rng.shuffle(pool)
    out = []
    for d in pool[:n]:
        host = ("www." + d) if rng.random() < 0.35 and d.count(".") == 1 else d
        if varied and rng.random() < S.VARIED_PATH_SHARE:
            path = benign_path(rng)
        else:
            path = _fill(rng.choice(_BENIGN_PATHS), rng)
        out.append(f"https://{host}{path}")
    return out


# ---------- table building and splitting ----------

def build_url_table(phish_urls: List[str], benign_urls: List[str], max_per_group: int = S.MAX_PER_GROUP,
                    benign_ratio: float = S.BENIGN_RATIO, seed: int = S.SEED) -> pd.DataFrame:
    """Columns: url,label,group. Caps phishing rows per host group, then matches benign count."""
    rng = random.Random(seed)
    phish = list(dict.fromkeys(phish_urls))
    rng.shuffle(phish)
    kept, per = [], {}
    for u in phish:
        g = group_key(u)
        if per.get(g, 0) < max_per_group:
            per[g] = per.get(g, 0) + 1
            kept.append(u)
    n_benign = min(len(benign_urls), int(round(len(kept) * benign_ratio)))
    benign = benign_urls[:n_benign]
    df = pd.DataFrame({"url": kept + benign, "label": [1] * len(kept) + [0] * len(benign)})
    df["group"] = df["url"].map(group_key)
    return df.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def group_split(df: pd.DataFrame, fractions: Tuple[float, float, float] = S.SPLIT_FRACTIONS,
                seed: int = S.SEED) -> Dict[str, pd.DataFrame]:
    """Train/validation/test split where one host group never appears in two splits."""
    rng = np.random.default_rng(seed)
    sizes = df.groupby("group").size()
    groups = np.array(sizes.index.to_numpy(), copy=True)  # newer pandas returns read-only arrays
    rng.shuffle(groups)
    total = int(sizes.sum())
    targets = np.array(fractions) * total
    filled = np.zeros(3)
    assign = {}
    for g in groups:
        k = int(np.argmax((targets - filled) / targets))  # split with the largest relative deficit
        assign[g] = k
        filled[k] += sizes[g]
    which = df["group"].map(assign)
    return {name: df[which == i].reset_index(drop=True) for i, name in enumerate(["train", "val", "test"])}


# ---------- UCI ARFF ----------

def load_uci_arff(path: Path = S.UCI_ARFF) -> Tuple[pd.DataFrame, np.ndarray]:
    """Minimal ARFF reader (no extra dependency). Returns (features, y) with y=1 for phishing.
    UCI Phishing Websites: 30 features valued -1/0/1 and `Result` where -1 = phishing, 1 = legitimate."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(path)
    names, rows, in_data = [], [], False
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("%"):
                continue
            low = line.lower()
            if in_data:
                rows.append([float(x) for x in line.split(",")])
            elif low.startswith("@attribute"):
                names.append(line.split()[1].strip("'\""))
            elif low.startswith("@data"):
                in_data = True
    df = pd.DataFrame(rows, columns=names)
    result_col = next(c for c in df.columns if c.lower() == "result")
    y = (df[result_col] == -1).astype(int).to_numpy()
    X = df.drop(columns=[result_col]).drop_duplicates()
    y = y[X.index.to_numpy()]
    return X.reset_index(drop=True), y


# ---------- optional real text corpus ----------

def load_text_csv(path: Path = S.TEXT_CSV) -> pd.DataFrame | None:
    """Optional: data/raw/email_text/messages.csv with columns text,label (1=phish, 0=benign)."""
    path = Path(path)
    if not path.exists():
        return None
    df = pd.read_csv(path)
    if not {"text", "label"} <= set(df.columns):
        raise ValueError(f"{path.name}: needs columns text,label; found {list(df.columns)}")
    df = df.dropna(subset=["text", "label"])
    df["label"] = df["label"].astype(int)
    return df[["text", "label"]].reset_index(drop=True)
