"""Adapter for the organizers' common labeled test set (data/test_set/).

Format was not known when this was written, so the adapter is deliberately tolerant:
  * files: .csv, .jsonl, .json (a list of objects)
  * URL column:    url | link | destination | decoded_url
  * label column:  label | is_phish | phish | class | target | y
                   phish-like values: 1, true, phish, phishing, malicious, bad, spam
                   benign-like values: 0, false, benign, legitimate, legit, safe, good, ham
  * optional text: text | body | body_text | message | subject   (feeds the text model)
  * optional channel: channel | source | type   (contains "qr" -> QR group, else plain-link group)

The threshold is the one chosen on OUR validation split (scorer.threshold). Nothing is tuned on this set.
Defanged URLs (hxxp, [.]) are refanged as text only so the model sees the original string; no network.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from .metrics import confusion_metrics
from .safe import refang_for_scoring

ROOT = Path(__file__).resolve().parents[2]
TEST_DIR = ROOT / "data" / "test_set"

URL_KEYS = ("url", "link", "destination", "decoded_url")
LABEL_KEYS = ("label", "is_phish", "phish", "class", "target", "y")
TEXT_KEYS = ("text", "body", "body_text", "message", "subject")
CHANNEL_KEYS = ("channel", "source", "type")
POS = {"1", "true", "phish", "phishing", "malicious", "bad", "spam", "yes"}
NEG = {"0", "false", "benign", "legitimate", "legit", "safe", "good", "ham", "no"}


def find_files(folder: Path = TEST_DIR) -> list:
    if not folder.exists():
        return []
    return sorted(p for p in folder.rglob("*")
                  if p.is_file() and p.suffix.lower() in (".csv", ".jsonl", ".json"))


def _read(path: Path) -> list:
    suf = path.suffix.lower()
    if suf == ".csv":
        with path.open(newline="", encoding="utf-8-sig") as fh:
            return list(csv.DictReader(fh))
    if suf == ".jsonl":
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = next((v for v in data.values() if isinstance(v, list)), [])
    return list(data)


def _pick(row: dict, keys) -> str | None:
    low = {str(k).strip().lower(): v for k, v in row.items()}
    for k in keys:
        if k in low and low[k] not in (None, ""):
            return str(low[k])
    return None


def load_rows(files: list) -> tuple:
    rows, skipped = [], 0
    for f in files:
        for r in _read(f):
            url, lab = _pick(r, URL_KEYS), _pick(r, LABEL_KEYS)
            lab_n = None if lab is None else lab.strip().lower()
            if not url or lab_n not in POS | NEG:
                skipped += 1
                continue
            ch = (_pick(r, CHANNEL_KEYS) or "").lower()
            rows.append({"url": refang_for_scoring(url), "y": 1 if lab_n in POS else 0,
                         "text": _pick(r, TEXT_KEYS), "channel": "qr" if "qr" in ch else "plain"})
    return rows, skipped


def run_testset(scorer, threshold: float, folder: Path = TEST_DIR) -> dict | None:
    """Returns None when there is no usable organizers' set. Never raises on a missing folder."""
    files = find_files(folder)
    if not files:
        return None
    rows, skipped = load_rows(files)
    if not rows:
        return {"available": False, "files": [p.name for p in files], "skipped_rows": skipped,
                "reason": "files found but no rows had a recognizable url and label column; "
                          "edit URL_KEYS / LABEL_KEYS in src/evaluate/testset.py"}
    y, pred, by_ch = [], [], {"qr": ([], []), "plain": ([], [])}
    for i, r in enumerate(rows):
        s = scorer.score_url_text(f"ts-{i}", r["url"], message_text=r["text"])
        p = int(s.final_score >= threshold)
        y.append(r["y"])
        pred.append(p)
        by_ch[r["channel"]][0].append(r["y"])
        by_ch[r["channel"]][1].append(p)
    out = confusion_metrics(y, pred)
    out.update({
        "available": True, "files": [p.name for p in files], "skipped_rows": skipped,
        "threshold": threshold, "threshold_source": "chosen on our own validation split, not on this set",
        "by_channel": {k: confusion_metrics(*v) for k, v in by_ch.items() if v[0]},
    })
    return out
