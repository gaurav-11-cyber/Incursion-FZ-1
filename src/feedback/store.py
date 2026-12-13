"""Feedback file: one JSON line per analyst decision. Text only, nothing is opened or fetched.

Only links that are already in the system (decoded from fixtures) can receive feedback, so no free text
from outside ever enters the training data. A later decision on the same link replaces the earlier one.
"""
from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from src.classify.features import group_key
from src.classify.scoring import defang

from . import settings as FS

VERDICTS = ("phish", "safe")


def target_of(link) -> str:
    """The URL the model actually scores: the mock-resolved destination for a known shortener, else the link."""
    if getattr(link, "is_shortener", False) and getattr(link, "resolved_url", None):
        return link.resolved_url
    return link.raw_value


def record_id(target: str) -> str:
    return hashlib.sha1(target.encode("utf-8")).hexdigest()[:10]


def group_hash(url: str) -> str:
    return hashlib.sha1(group_key(url).encode("utf-8")).hexdigest()[:12]


def load(path: Path | None = None) -> list[dict]:
    path = Path(path or FS.FEEDBACK_FILE)
    if not path.exists():
        return []
    rows = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            rows[r["id"]] = r  # later decisions replace earlier ones
    return sorted(rows.values(), key=lambda r: r["id"])


def _write(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    tmp.replace(path)


def blocked_reason(target: str, test_groups: set | None) -> str | None:
    """Why this link must not become training data, or None. Keeps the held-out split clean."""
    if test_groups and group_hash(target) in test_groups:
        return "this link's domain group is part of the held-out test split, so it cannot be used for training"
    return None


def add(link, verdict: str, path: Path | None = None, test_groups: set | None = None, source: str = "dashboard") -> dict:
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {VERDICTS}")
    if (getattr(link, "payload_type", "url") or "url") != "url":
        raise ValueError("only web links can receive feedback")
    target = target_of(link)
    why = blocked_reason(target, test_groups)
    if why:
        raise ValueError(why)
    rec = {"id": record_id(target), "msg_id": link.msg_id, "target": target, "link_defanged": defang(target),
           "verdict": verdict, "source": source, "ts": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    path = Path(path or FS.FEEDBACK_FILE)
    rows = [r for r in load(path) if r["id"] != rec["id"]] + [rec]
    _write(sorted(rows, key=lambda r: r["id"]), path)
    return rec


def remove(rec_id: str, path: Path | None = None) -> None:
    path = Path(path or FS.FEEDBACK_FILE)
    _write([r for r in load(path) if r["id"] != rec_id], path)


def load_demo(path: Path | None = None, demo: Path | None = None) -> list[dict]:
    """Replace the working file with the prepared demo feedback (same result every time)."""
    rows = load(demo or FS.DEMO_FEEDBACK_FILE)
    _write(rows, Path(path or FS.FEEDBACK_FILE))
    return rows


def reset(path: Path | None = None, models_dir: Path | None = None, report: Path | None = None) -> None:
    """Delete the working feedback, the refit model and the saved comparison. The base models are untouched."""
    Path(path or FS.FEEDBACK_FILE).unlink(missing_ok=True)
    shutil.rmtree(models_dir or FS.FEEDBACK_MODELS_DIR, ignore_errors=True)
    Path(report or FS.REPORT_FILE).unlink(missing_ok=True)


def verdict_for(rows: list[dict], target: str) -> str | None:
    rid = record_id(target)
    return next((r["verdict"] for r in rows if r["id"] == rid), None)
