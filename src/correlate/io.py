from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOG_DIR = ROOT / "data" / "logs"
FIXTURE_DIR = ROOT / "data" / "fixtures" / "emails"
OUT_DIR = ROOT / "data" / "incidents"
REPORT_DIR = ROOT / "reports"

SCORE_CANDIDATES = (
    "reports/link_scores.jsonl",
    "reports/link_scores.json",
    "data/scores/link_scores.jsonl",
    "data/scores/link_scores.json",
    "reports/phase2_link_scores.jsonl",
)

MSG_ID_RE = re.compile(r"msg-\d+")


def parse_ts(value) -> datetime:
    if isinstance(value, datetime):
        dt = value
    else:
        s = str(value).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def norm_user(value) -> str:
    if not value:
        return ""
    addrs = getaddresses([str(value)])
    addr = addrs[0][1] if addrs and addrs[0][1] else str(value)
    return addr.strip().lower()


def read_json_any(path: Path):
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".jsonl":
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    return json.loads(text)


def load_events(path: Path | None = None) -> list[dict]:
    path = path or LOG_DIR / "auth_events.jsonl"
    rows = read_json_any(path)
    for r in rows:
        r["user"] = norm_user(r.get("user"))
        r["_ts"] = parse_ts(r["ts"])
    rows.sort(key=lambda r: r["_ts"])
    return rows


def load_alerts(path: Path | None = None) -> list[dict]:
    path = path or LOG_DIR / "alerts.jsonl"
    rows = read_json_any(path)
    for r in rows:
        r["user"] = norm_user(r.get("user"))
        r["_ts"] = parse_ts(r["ts"])
        r.setdefault("score", 0.0)
        r.setdefault("reasons", [])
    rows.sort(key=lambda r: r["_ts"])
    return rows


def load_ground_truth(path: Path | None = None) -> dict:
    path = path or LOG_DIR / "ground_truth.json"
    return read_json_any(path)


def _msg_id_from(name: str, *extra: str) -> str | None:
    for s in (name, *extra):
        if s:
            m = MSG_ID_RE.search(str(s))
            if m:
                return m.group(0)
    return None


def _load_json_fixture(path: Path) -> dict | None:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(d, dict):
        return None
    mid = d.get("id") or _msg_id_from(path.stem)
    if not mid or not (d.get("recipient") or d.get("to")) or not d.get("received_at"):
        return None
    return {
        "id": mid,
        "recipient": norm_user(d.get("recipient") or d.get("to")),
        "received_at": d["received_at"],
        "_ts": parse_ts(d["received_at"]),
        "subject": d.get("subject", ""),
        "sender": d.get("sender", ""),
        "path": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
    }


def _load_eml_fixture(path: Path) -> dict | None:
    with path.open("rb") as fh:
        msg = BytesParser(policy=policy.default).parse(fh)
    mid = (
        _msg_id_from(path.stem)
        or _msg_id_from("", msg.get("X-Fixture-Id", ""), msg.get("X-Message-Id", ""), msg.get("Message-ID", ""))
    )
    to = msg.get("To") or msg.get("Delivered-To")
    date = msg.get("Date")
    if not mid or not to or not date:
        return None
    dt = parsedate_to_datetime(str(date))
    return {
        "id": mid,
        "recipient": norm_user(str(to)),
        "received_at": dt.isoformat(),
        "_ts": parse_ts(dt),
        "subject": str(msg.get("Subject", "")),
        "sender": norm_user(str(msg.get("From", ""))),
        "path": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
    }


def load_messages(fixture_dir: Path | None = None) -> dict[str, dict]:
    fixture_dir = fixture_dir or FIXTURE_DIR
    out: dict[str, dict] = {}
    from .phase2_adapter import parsed_message
    for path in sorted(fixture_dir.rglob("*")):
        if path.suffix.lower() not in (".json", ".eml"):
            continue
        p1 = parsed_message(path)
        if p1:
            p1["recipient"] = norm_user(p1["recipient"])
            dt = parse_ts(p1["received_at"])
            p1["received_at"], p1["_ts"] = dt.isoformat(), dt
            p1["path"] = str(path)
            out.setdefault(p1["id"], p1)
            continue
        if path.suffix == ".json":
            m = _load_json_fixture(path)
        elif path.suffix == ".eml":
            m = _load_eml_fixture(path)
        else:
            continue
        if m and m["id"] not in out:
            out[m["id"]] = m
    return out


def _find_threshold(blob) -> float | None:
    if isinstance(blob, dict):
        for k in ("threshold", "decision_threshold", "final_threshold"):
            if isinstance(blob.get(k), (int, float)):
                return float(blob[k])
    return None


def load_link_scores(path: Path | None = None, threshold: float | None = None) -> tuple[dict[str, dict], float]:
    rows = None
    if path is None:
        try:
            from . import phase2_adapter
            rows, thr = phase2_adapter.score_fixtures()
        except (ImportError, FileNotFoundError) as exc:
            path = next((ROOT / rel for rel in SCORE_CANDIDATES if (ROOT / rel).exists()), None)
            if path is None:
                raise SystemExit(f"Could not run Phase 2 scoring ({exc}) and no saved LinkScores were found.\n"
                                 "Train Phase 2 first (python -m src.classify.train) or pass --scores FILE.")
    if rows is None:
        blob = read_json_any(path)
        thr = _find_threshold(blob)
        meta = path.with_name(path.name.split(".")[0] + ".meta.json")
        if thr is None and meta.exists():
            thr = _find_threshold(read_json_any(meta))
        cmeta = ROOT / "models" / "classifier_meta.json"
        if thr is None and cmeta.exists():
            thr = _find_threshold(read_json_any(cmeta))
        rows = blob.get("scores", blob.get("link_scores", [])) if isinstance(blob, dict) else blob
    threshold = threshold if threshold is not None else thr
    if threshold is None:
        raise SystemExit("LinkScores loaded but no threshold found; pass --threshold (scorer.threshold).")
    best: dict[str, dict] = {}
    for r in rows:
        mid = r.get("msg_id")
        if not mid:
            continue
        r = dict(r)
        r["final_score"] = float(r.get("final_score", 0.0))
        r["flagged"] = r["final_score"] >= threshold
        prev = best.get(mid)
        if prev is None or r["final_score"] > prev["final_score"]:
            r["n_links"] = (prev or {}).get("n_links", 0) + 1
            best[mid] = r
        else:
            prev["n_links"] = prev.get("n_links", 1) + 1
    return best, float(threshold)


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(clean(r), ensure_ascii=False) + "\n")


def clean(obj):
    if isinstance(obj, dict):
        return {k: clean(v) for k, v in obj.items() if not str(k).startswith("_")}
    if isinstance(obj, list):
        return [clean(v) for v in obj]
    if isinstance(obj, datetime):
        return obj.isoformat()
    return obj
