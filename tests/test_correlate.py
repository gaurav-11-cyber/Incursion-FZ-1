from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from src.correlate import CorrelateConfig, Correlator
from src.correlate.evaluate import evaluate, parse_expectations
from src.correlate.io import load_messages, parse_ts
from src.correlate.narrative import defang

IST = "+05:30"
THR = 0.5

HOME = {
    "user042": ("10.1.0.42", "dev-042", "IN", "Bhubaneswar", 20.29, 85.82),
    "user011": ("10.1.0.11", "dev-011", "IN", "Pune", 18.52, 73.85),
    "user023": ("10.1.0.23", "dev-023", "IN", "Pune", 18.52, 73.85),
    "user058": ("10.1.0.58", "dev-058", "IN", "Mumbai", 19.07, 72.87),
    "user031": ("10.1.0.31", "dev-031", "IN", "Pune", 18.52, 73.85),
    "user064": ("10.1.0.64", "dev-064", "IN", "Delhi", 28.61, 77.20),
    "user070": ("10.1.0.70", "dev-070", "IN", "Pune", 18.52, 73.85),
    "user019": ("10.1.0.19", "dev-019", "IN", "Pune", 18.52, 73.85),
    "user017": ("10.1.0.17", "dev-017", "IN", "Pune", 18.52, 73.85),
}


def u(name):
    return f"{name}@corp.test"


def ts(s):
    return f"2026-12-{s}:00{IST}"


def ev(eid, user, when, ip=None, dev=None, cc=None, city=None, action=None, detail=None, result="success"):
    h = HOME[user]
    e = {"event_id": eid, "ts": ts(when), "user": u(user), "result": result,
         "ip": ip or h[0], "device_id": dev or h[1], "country": cc or h[2], "city": city or h[3],
         "lat": h[4], "lon": h[5], "user_agent": "Mozilla/5.0"}
    if action:
        e["action"] = action
    if detail:
        e["detail"] = detail
    e["_ts"] = parse_ts(e["ts"])
    return e


def al(aid, eid, user, when, score, reasons):
    return {"alert_id": aid, "kind": "login_anomaly", "user": u(user), "ts": ts(when), "_ts": parse_ts(ts(when)),
            "score": score, "reasons": reasons, "evidence_ref": eid}


def scenario():
    events, alerts = [], []
    n = 0
    for user in HOME:
        for day in range(1, 10):
            n += 1
            events.append(ev(f"ev-b{n:04d}", user, f"{day:02d}T09:{n % 50:02d}"))

    events += [
        ev("ev-9001", "user042", "10T12:15", "203.0.113.9", "dev-777", "DE", "Frankfurt"),
        ev("ev-9002", "user042", "10T12:21", "203.0.113.9", "dev-777", "DE", "Frankfurt",
           action="mailbox_forward_rule", detail="forward all mail to drop@exfil.test"),
        ev("ev-9003", "user042", "11T03:10"),
        ev("ev-9101", "user011", "10T13:00", "198.51.100.7", "dev-901", "NL", "Amsterdam"),
        ev("ev-9102", "user011", "10T13:20", "198.51.100.7", "dev-901", "NL", "Amsterdam", action="bulk_download"),
        ev("ev-9201", "user023", "10T15:00", "198.51.100.23", "dev-923", "SG", "Singapore"),
        ev("ev-9301", "user058", "11T09:00", "192.0.2.58", "dev-958", "US", "Ashburn"),
        ev("ev-9401", "user031", "10T23:50"),
        ev("ev-9501", "user064", "10T16:00", dev="dev-064b"),
        ev("ev-9601", "user019", "10T10:30", "192.0.2.19", "dev-919", "RU", "Moscow"),
        ev("ev-9602", "user019", "10T10:40", "192.0.2.19", "dev-919", "RU", "Moscow", action="mailbox_forward_rule"),
    ]
    alerts += [
        al("al-log-0072", "ev-9001", "user042", "10T12:15", 0.93, ["First login from DE in 30 days", "Frankfurt login after Bhubaneswar login"]),
        al("al-log-0073", "ev-9002", "user042", "10T12:21", 0.88, ["Mailbox forwarding rule created"]),
        al("al-log-0074", "ev-9003", "user042", "11T03:10", 0.55, ["03:10 login; usual window is 09:00 to 19:00"]),
        al("al-log-0081", "ev-9101", "user011", "10T13:00", 0.9, ["First login from NL in 30 days", "Unrecognised device"]),
        al("al-log-0082", "ev-9102", "user011", "10T13:20", 0.8, ["Bulk download"]),
        al("al-log-0091", "ev-9201", "user023", "10T15:00", 0.85, ["First login from SG in 30 days", "Unrecognised device"]),
        al("al-log-0101", "ev-9301", "user058", "11T09:00", 0.8, ["First login from US in 30 days", "Unrecognised device"]),
        al("al-log-0111", "ev-9401", "user031", "10T23:50", 0.6, ["23:50 login; usual window is 09:00 to 19:00"]),
        al("al-log-0121", "ev-9501", "user064", "10T16:00", 0.6, ["Unrecognised device"]),
        al("al-log-0131", "ev-9601", "user019", "10T10:30", 0.9, ["First login from RU in 30 days"]),
        al("al-log-0132", "ev-9602", "user019", "10T10:40", 0.85, ["Mailbox forwarding rule created"]),
    ]

    def msg(mid, user, when):
        return {"id": mid, "recipient": u(user), "received_at": ts(when), "_ts": parse_ts(ts(when))}

    messages = {m["id"]: m for m in [
        msg("msg-001", "user042", "10T10:02"), msg("msg-002", "user011", "10T11:15"),
        msg("msg-003", "user023", "10T12:40"), msg("msg-004", "user031", "10T13:05"),
        msg("msg-005", "user058", "10T14:20"), msg("msg-006", "user064", "10T15:00"),
        msg("msg-007", "user070", "10T15:30"), msg("msg-008", "user042", "10T16:00"),
        msg("msg-009", "user042", "10T10:30"), msg("msg-010", "user042", "10T09:00"),
        msg("msg-011", "user019", "10T09:30"), msg("msg-012", "user017", "10T17:10"),
    ]}
    raw = {"msg-001": 0.92, "msg-002": 0.40, "msg-003": 0.81, "msg-004": 0.77, "msg-005": 0.88,
           "msg-006": 0.35, "msg-008": 0.70, "msg-009": 0.85, "msg-010": 0.05, "msg-011": 0.10, "msg-012": 0.90}
    scores = {m: {"msg_id": m, "url": f"hxxp://verify-{m}[.]example/login", "final_score": s,
                  "flagged": s >= THR, "top_reasons": ["hyphens"]} for m, s in raw.items()}

    gt = {
        "fixture_expectations": {"join": ["msg-001", "msg-009", "msg-003", "msg-005", "msg-002"],
                                 "no_join": ["msg-008", "msg-010", "msg-004", "msg-006", "msg-007", "msg-011", "msg-012"]},
        "attacks": [
            {"attack_id": "atk-1", "user": u("user042"), "event_ids": ["ev-9001", "ev-9002"], "linked_msg_ids": ["msg-001", "msg-009"]},
            {"attack_id": "atk-2", "user": u("user011"), "event_ids": ["ev-9101", "ev-9102"], "linked_msg_ids": ["msg-002"]},
            {"attack_id": "atk-3", "user": u("user023"), "event_ids": ["ev-9201"], "linked_msg_ids": ["msg-003"]},
            {"attack_id": "atk-4", "user": u("user058"), "event_ids": ["ev-9301"], "linked_msg_ids": ["msg-005"]},
            {"attack_id": "atk-5", "user": u("user019"), "event_ids": ["ev-9601", "ev-9602"], "linked_msg_ids": []},
        ],
    }
    return events, alerts, messages, scores, gt


@pytest.fixture
def run():
    events, alerts, messages, scores, gt = scenario()
    result = Correlator(events, alerts, CorrelateConfig()).correlate(messages, scores)
    return result, events, alerts, messages, scores, gt


def joined(result):
    return {m for inc in result["incidents"] for m in inc["evidence"]["msg_ids"]}


def test_demo_three_alerts_become_one_incident(run):
    result = run[0]
    inc = next(i for i in result["incidents"] if "msg-001" in i["evidence"]["msg_ids"])
    assert {"al-msg-001", "al-log-0072", "al-log-0073"} <= set(inc["alerts"])
    assert "al-log-0074" not in inc["alerts"]
    assert inc["severity"] in ("high", "critical")
    assert inc["attack_tags"] == ["T1566", "T1078", "T1114.003"]
    assert "203.0.113[.]9" in inc["explanation"]
    assert "http://" not in json.dumps(inc)


def test_expected_joins_match_answer_key(run):
    result, *_ , gt = run
    expect = parse_expectations(gt)
    got = joined(result)
    assert {m for m, v in expect.items() if v} == got


def test_identity_alone_never_joins(run):
    result = run[0]
    got = joined(result)
    assert "msg-004" not in got
    assert "msg-008" not in got
    assert "msg-011" not in got


def test_unflagged_link_rescued_only_by_strong_trail(run):
    result = run[0]
    inc = next(i for i in result["incidents"] if "msg-002" in i["evidence"]["msg_ids"])
    pair = inc["evidence"]["pairs"][0]
    assert pair["path"] == "rescued_by_trail" and not pair["flagged"]
    assert "msg-006" not in joined(result)


def test_fairness_unmatched_items_stay_separate(run):
    result = run[0]
    ids = {a["alert_id"] for a in result["standalone_alerts"]}
    assert {"al-msg-004", "al-msg-008", "al-msg-012"} <= ids
    assert {"al-log-0111", "al-log-0131", "al-log-0132", "al-log-0074"} <= ids
    assert result["stats"]["alert_reduction"] > 1


def test_evaluation_scores_perfect_on_scenario(run):
    result, events, alerts, messages, scores, gt = run
    ev = evaluate(result, messages, gt, events, alerts)
    m = ev["metrics"]
    assert m["correlation_accuracy"] == 1.0
    assert m["grouping_accuracy"] == 1.0
    assert m["alert_purity"] == 1.0


def test_defang():
    assert defang("http://paytm-verify-login.example/a?id=1") == "hxxp://paytm-verify-login[.]example/a?id=1"
    assert defang("hxxp://paytm-verify-login[.]example/a?id=1") == "hxxp://paytm-verify-login[.]example/a?id=1"


def test_url_host_refangs_phase2_display_url():
    from src.correlate.engine import url_host
    assert url_host("hxxps://paytm-verify-login[.]example/a") == "paytm-verify-login.example"


def test_eml_and_json_fixture_loading(tmp_path: Path):
    (tmp_path / "msg-001.json").write_text(json.dumps({
        "id": "msg-001", "received_at": "2026-12-10T10:02:00+05:30", "recipient": "user042@corp.test"}))
    (tmp_path / "msg-009.eml").write_text(
        "From: IT <it@corp-helpdesk.test>\nTo: User 42 <User042@corp.test>\n"
        "Date: Thu, 10 Dec 2026 10:30:00 +0530\nSubject: Password expiry\n\nbody\n")
    msgs = load_messages(tmp_path)
    assert msgs["msg-001"]["recipient"] == "user042@corp.test"
    assert msgs["msg-009"]["recipient"] == "user042@corp.test"
    assert msgs["msg-009"]["_ts"] == parse_ts("2026-12-10T10:30:00+05:30")


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(not (ROOT / "data/logs/alerts.jsonl").exists(), reason="Phase 3 logs not generated")
def test_real_data_demo_incident():
    from src.correlate.io import load_alerts, load_events, load_link_scores
    try:
        scores, _ = load_link_scores()
    except SystemExit:
        pytest.skip("Phase 2 LinkScores not available")
    result = Correlator(load_events(), load_alerts()).correlate(load_messages(), scores)
    inc = next(i for i in result["incidents"] if "msg-001" in i["evidence"]["msg_ids"])
    assert "al-log-0072" in inc["alerts"]
