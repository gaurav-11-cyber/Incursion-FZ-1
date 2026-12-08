"""Phase 3 done-when checks for the detectors."""
from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest

from src.anomaly.detectors import RuleDetectors, detect
from src.anomaly.evaluate import evaluate, run
from src.common.schemas import Alert, LogEvent
from src.logsim.config import SimConfig
from src.logsim.generator import LogSimulator

T0 = datetime.fromisoformat("2026-11-01T10:00:00+05:30")
HOME = ("IN", "Bhubaneswar", 20.30, 85.82)


def ev(i, minutes, result="success", place=HOME, dev="dev-aaa", action="login", detail=""):
    c, city, lat, lon = place
    return LogEvent(event_id=f"ev-{i:04d}", ts=(T0 + timedelta(minutes=minutes)).isoformat(),
                    user="u@corp.test", result=result, ip="10.0.0.1", country=c, city=city,
                    lat=lat, lon=lon, device_id=dev, user_agent="ua", action=action, detail=detail)


def history(n_days=10):
    """Two sign-ins a day 10:00 and 15:00 at home on one device."""
    out, i = [], 0
    for d in range(n_days):
        for h in (0, 300):
            out.append(ev(i, d * 1440 + h))
            i += 1
    return out, i, n_days * 1440


def rule_hits(events):
    return RuleDetectors().run(events)


def test_impossible_travel_new_country_new_device():
    hist, i, t = history()
    hist.append(ev(i, t + 0))
    hist.append(ev(i + 1, t + 20, place=("DE", "Frankfurt", 50.11, 8.68), dev="dev-777"))
    hits = {h.detector: h for h in rule_hits(hist) if h.event_id == f"ev-{i + 1:04d}"}
    assert {"impossible_travel", "new_country", "new_device"} <= set(hits)
    assert "Frankfurt login 20 minutes after Bhubaneswar login" in hits["impossible_travel"].reason
    assert "First login from DE in 30 days" in hits["new_country"].reason
    assert "Unrecognised device" in hits["new_device"].reason


def test_return_leg_home_is_not_blamed():
    hist, i, t = history()
    hist.append(ev(i, t, place=("DE", "Frankfurt", 50.11, 8.68), dev="dev-777"))
    hist.append(ev(i + 1, t + 30))   # real user back at home
    travel = [h for h in rule_hits(hist) if h.detector == "impossible_travel"]
    assert travel and all(h.event_id == f"ev-{i:04d}" for h in travel)


def test_failure_burst():
    hist, i, t = history()
    for k in range(7):
        hist.append(ev(i + k, t + k, result="failure"))
    hist.append(ev(i + 7, t + 8))
    hits = [h for h in rule_hits(hist) if h.detector == "failure_burst"]
    assert len(hits) == 1 and hits[0].reason.startswith("7 failed sign-ins")


def test_single_typo_is_not_a_burst():
    hist, i, t = history()
    hist += [ev(i, t, result="failure"), ev(i + 1, t + 1)]
    assert not [h for h in rule_hits(hist) if h.detector == "failure_burst"]


def test_odd_hours():
    hist, i, t = history(16)
    hist.append(ev(i, t - 600 + 192))
    hits = [h for h in rule_hits(hist) if h.detector == "odd_hours"]
    assert hits and hits[0].reason.startswith("03:12 login; usual window is 10:")


def test_post_compromise_rules():
    hist, i, t = history()
    hist.append(ev(i, t, action="mail_forward_rule", detail="to=colleague@corp.test"))
    hist.append(ev(i + 1, t + 1, action="mail_forward_rule", detail="to=x@relay-mail.example"))
    hist.append(ev(i + 2, t + 2, action="file_download", detail="files=40"))
    hist.append(ev(i + 3, t + 3, action="file_download", detail="files=640"))
    hits = {h.event_id: h for h in rule_hits(hist) if h.detector == "post_compromise"}
    assert set(hits) == {f"ev-{i + 1:04d}", f"ev-{i + 3:04d}"}
    assert "relay-mail[.]example" in hits[f"ev-{i + 1:04d}"].reason   # defanged


def test_no_alerts_during_warmup_for_history_rules():
    hist, _, _ = history(3)
    hist.append(ev(999, 3 * 1440, dev="dev-new"))
    assert not rule_hits(hist)


@pytest.fixture(scope="module")
def sim_detect():
    events, truth = LogSimulator(SimConfig(seed=2027)).run()
    truth["days"] = 30
    alerts, hits = detect(events, seed=2027)
    return events, truth, alerts, hits


def test_one_alert_per_event_with_shape(sim_detect):
    _, _, alerts, _ = sim_detect
    refs = [a.evidence_ref for a in alerts]
    assert len(refs) == len(set(refs))
    for a in alerts:
        assert isinstance(a, Alert) and a.kind == "login_anomaly"
        assert 0 < a.score < 1 and a.reasons and a.ts.endswith("+05:30")
    assert [a.alert_id for a in alerts] == [f"al-log-{n:04d}" for n in range(1, len(alerts) + 1)]


def test_detectors_are_deterministic(sim_detect):
    events, _, alerts, _ = sim_detect
    again, _ = detect(events, seed=2027)
    assert [a.to_dict() for a in again] == [a.to_dict() for a in alerts]


def test_demo_alert_has_plain_reasons(sim_detect):
    _, truth, alerts, _ = sim_detect
    demo = next(a for a in truth["attacks"] if a["attack_id"] == "atk-demo-042")
    login_alert = next(a for a in alerts if a.evidence_ref == demo["event_ids"][0])
    text = " | ".join(login_alert.reasons)
    assert "Frankfurt login 25 minutes after Bhubaneswar login" in text
    assert "First login from DE in 30 days" in text
    assert "Unrecognised device dev-777" in text
    assert login_alert.score >= 0.9
    fwd_alert = next(a for a in alerts if a.evidence_ref == demo["event_ids"][1])
    assert "forwarding rule" in fwd_alert.reasons[0]


def test_every_scripted_attack_is_listed(sim_detect):
    events, truth, alerts, hits = sim_detect
    m = evaluate(events, truth, alerts, hits)
    scripted = {a["attack_id"] for a in truth["attacks"] if a["scripted"]}
    caught = {a["attack_id"] for a in m["per_attack"] if a["caught"]}
    assert scripted <= caught


def test_metrics_saved(tmp_path):
    from src.logsim.generator import generate
    p = generate(2027, tmp_path / "logs")
    m = run(str(p["events"]), str(p["truth"]), str(tmp_path / "alerts.jsonl"),
            str(tmp_path / "reports"), heldout=False)
    saved = json.loads((tmp_path / "reports" / "phase3_anomaly_metrics.json").read_text())
    assert saved["overall"]["recall"] == m["overall"]["recall"]
    for key in ("recall", "false_alert_share", "event_fpr"):
        assert saved["overall"][key] is not None
    assert set(saved["recall_by_attack_type"]) == {"impossible_travel", "new_country", "odd_hours",
                                                   "new_device", "failure_burst", "post_compromise"}
    assert (tmp_path / "reports" / "phase3_report.md").read_text().startswith("# Phase 3 report")
