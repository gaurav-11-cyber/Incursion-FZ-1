"""Load everything once: models, fixtures (ingest + scores), logs, and the correlation result.

Nothing here touches the network. Fixture labels are read ONLY to compute evaluation numbers;
they are never passed to any model.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, is_dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
REPORT_DIR = ROOT / "reports"
QR_SOURCES = ("qr_image", "qr_pdf")
PLAIN_SOURCES = ("plain_text", "html_href")
RULE_THRESHOLD_DEFAULT = 0.5

# Used only if a fixture file carries no label itself (taken from the fixture list in the project notes).
LABEL_FALLBACK = {
    "msg-001": "phish_qr", "msg-002": "phish_qr", "msg-003": "phish_qr", "msg-004": "phish_qr",
    "msg-005": "phish_qr", "msg-006": "phish_qr", "msg-007": "qr_nonurl", "msg-008": "phish_qr",
    "msg-009": "phish_link", "msg-010": "benign", "msg-011": "benign", "msg-012": "phish_qr",
}


def to_dict(obj) -> dict:
    if isinstance(obj, dict):
        return dict(obj)
    if is_dataclass(obj):
        return asdict(obj)
    return dict(vars(obj))


def best_score_dict(link_scores, threshold: float):
    """Best (highest final_score) LinkScore of one message, in the dict shape the Correlator expects."""
    if not link_scores:
        return None
    best = max(link_scores, key=lambda s: s.final_score)
    d = to_dict(best)
    d["final_score"] = float(d["final_score"])
    d["flagged"] = d["final_score"] >= threshold
    d["n_links"] = len(link_scores)
    return d


def incident_msg_ids(inc: dict) -> set:
    ids = set((inc.get("evidence") or {}).get("msg_ids") or [])
    for a in inc.get("alerts") or []:
        a = str(a)
        if a.startswith("al-msg-"):
            ids.add(a[len("al-msg-"):])
    return ids


@dataclass
class FixtureRecord:
    msg_id: str
    path: str
    parsed: Any
    links: list
    scores: list          # LinkScore for every decoded URL link (full pipeline)
    silo_scores: list     # LinkScore using plain-text / HTML links only (silo scanner)
    rule_scores: list     # [{"url","score","reasons"}] hand-written rules on every decoded URL
    label: str
    label_source: str     # "fixture" or "fallback"
    truth: int            # 1 = phishing message, 0 = benign / non-URL QR
    channel: str          # "qr" if any QR link was decoded, else "plain"


@dataclass
class Context:
    scorer: Any
    cfg: Any
    events: list
    alerts: list
    messages: dict
    gt: dict
    link_scores: dict
    threshold: float
    rule_threshold: float
    result: dict
    fixtures: list = field(default_factory=list)

    @property
    def by_id(self) -> dict:
        return {f.msg_id: f for f in self.fixtures}


def _rule_threshold() -> float:
    p = REPORT_DIR / "phase2_metrics.json"
    try:
        return float(json.loads(p.read_text())["rule_baseline"]["threshold"])
    except Exception:
        return RULE_THRESHOLD_DEFAULT


def build_context() -> Context:
    from src.classify.rules import rule_score
    from src.classify.scoring import LinkScorer, defang
    from src.correlate import CorrelateConfig, Correlator
    from src.correlate.io import (load_alerts, load_events, load_ground_truth, load_link_scores,
                                  load_messages)
    from src.ingest import ingest_file
    from src.ingest.pipeline import message_files

    scorer = LinkScorer()
    cfg = CorrelateConfig()
    events, alerts = load_events(), load_alerts()
    messages = load_messages()
    gt = load_ground_truth()
    link_scores, thr = load_link_scores()
    result = Correlator(events, alerts, cfg).correlate(messages, link_scores)

    fixtures = []
    for path in message_files():
        parsed, links = ingest_file(path)
        msg = parsed.message
        scores = scorer.score_message(parsed, links)
        silo_links = [l for l in links if l.source in PLAIN_SOURCES]
        silo_scores = scorer.score_message(parsed, silo_links) if silo_links else []
        rules = []
        for l in links:
            if (l.payload_type or "url") != "url":
                continue
            target = l.resolved_url if (l.is_shortener and l.resolved_url) else l.raw_value
            sc, why = rule_score(target, is_shortener=bool(l.is_shortener))
            rules.append({"url": defang(target), "score": float(sc), "reasons": list(why)[:3]})
        label, src = msg.label, "fixture"
        if not label:
            label, src = LABEL_FALLBACK.get(msg.id, "unknown"), "fallback"
        fixtures.append(FixtureRecord(
            msg_id=msg.id, path=str(path), parsed=parsed, links=list(links), scores=scores,
            silo_scores=silo_scores, rule_scores=rules, label=label, label_source=src,
            truth=1 if str(label).startswith("phish") else 0,
            channel="qr" if any(l.source in QR_SOURCES for l in links) else "plain"))

    return Context(scorer=scorer, cfg=cfg, events=events, alerts=alerts, messages=messages, gt=gt,
                   link_scores=link_scores, threshold=float(scorer.threshold),
                   rule_threshold=_rule_threshold(), result=result, fixtures=fixtures)
