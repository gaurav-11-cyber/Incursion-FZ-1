from __future__ import annotations

from dataclasses import asdict, is_dataclass
from pathlib import Path


def _as_dict(obj) -> dict:
    if isinstance(obj, dict):
        return dict(obj)
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    if is_dataclass(obj):
        return asdict(obj)
    return dict(vars(obj))


def _g(obj, name, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def fixture_files(folder: Path) -> list[Path]:
    return sorted(p for p in Path(folder).iterdir() if p.suffix.lower() in {".eml", ".json"})


def score_fixtures(folder: Path | None = None) -> tuple[list[dict], float]:
    """Score every fixture exactly like `python -m src.classify.score_fixtures` (Phase 1 ingest + Phase 2 LinkScorer)."""
    from src.classify.scoring import LinkScorer
    from src.ingest import ingest_file
    from .io import FIXTURE_DIR

    scorer = LinkScorer()
    rows: list[dict] = []
    for f in fixture_files(folder or FIXTURE_DIR):
        parsed, links = ingest_file(f)
        for s in scorer.score_message(parsed, links):
            rows.append(_as_dict(s))
    return rows, float(scorer.threshold)


def parsed_message(path: Path) -> dict | None:
    """Recipient / received_at / id from Phase 1's own parser, or None if unavailable."""
    try:
        from src.ingest.email_parser import load_message
        parsed = load_message(path)
    except Exception:
        return None
    msg = _g(parsed, "message", parsed)
    mid, to, ts = _g(msg, "id"), _g(msg, "recipient"), _g(msg, "received_at")
    if not (mid and to and ts):
        return None
    return {"id": mid, "recipient": to, "received_at": ts,
            "subject": _g(msg, "subject", "") or "", "sender": _g(msg, "sender", "") or ""}
