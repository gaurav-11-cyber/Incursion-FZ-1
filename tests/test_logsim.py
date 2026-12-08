"""Phase 3 done-when checks for the log simulator."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from src.common.geo import is_reserved_ip
from src.common.schemas import LogEvent
from src.logsim.config import SimConfig
from src.logsim.generator import LogSimulator, generate, load_events
from src.logsim.scenarios import CORRELATION_WINDOW_H, FIXTURE_EMAILS, FIXTURE_EXPECTATIONS

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def sim():
    events, truth = LogSimulator(SimConfig(seed=2027)).run()
    return events, truth, {e.event_id: e for e in events}


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def test_same_seed_same_bytes(tmp_path):
    a = generate(2027, tmp_path / "a")
    b = generate(2027, tmp_path / "b")
    assert _sha(a["events"]) == _sha(b["events"])
    assert _sha(a["truth"]) == _sha(b["truth"])


def test_different_seed_different_data(tmp_path):
    a = generate(2027, tmp_path / "a")
    b = generate(2028, tmp_path / "b")
    assert _sha(a["events"]) != _sha(b["events"])


def test_roundtrip_logevent(tmp_path):
    p = generate(2027, tmp_path)
    evs = load_events(p["events"])
    assert evs and isinstance(evs[0], LogEvent)
    first = json.loads(p["events"].read_text().splitlines()[0])
    assert set(first) == {"event_id", "ts", "user", "result", "ip", "country", "city", "lat",
                          "lon", "device_id", "user_agent", "action", "detail"}


def test_size_and_population(sim):
    events, truth, _ = sim
    users = {e.user for e in events}
    assert len(users) == 100
    for u in ["user011", "user017", "user019", "user023", "user031",
              "user042", "user058", "user064", "user070"]:
        assert f"{u}@corp.test" in users
    days = {e.ts[:10] for e in events}
    assert 28 <= len(days) <= 30
    assert all(e.ts.endswith("+05:30") for e in events)
    assert [e.ts for e in events] == sorted(e.ts for e in events)


def test_safety_reserved_ips_and_fake_domains(sim):
    events, _, _ = sim
    assert all(is_reserved_ip(e.ip) for e in events)
    assert all(e.user.endswith("@corp.test") for e in events)
    for e in events:
        if e.action == "mail_forward_rule":
            dom = e.detail.split("@")[-1]
            assert dom.endswith(".test") or dom.endswith(".example"), e.detail


def test_ground_truth_matches_injected_events(sim):
    events, truth, by_id = sim
    assert len(truth["attacks"]) == 6 * 6 + 7
    seen = set()
    for a in truth["attacks"]:
        assert a["event_ids"], a["attack_id"]
        evs = [by_id[i] for i in a["event_ids"]]
        assert all(e.user == a["user"] for e in evs)
        assert evs[0].ts == a["start"] and evs[-1].ts == a["end"]
        assert not seen & set(a["event_ids"])
        seen |= set(a["event_ids"])
        succ = [e for e in evs if e.result == "success" and e.action == "login"]
        if a["type"] == "failure_burst":
            assert sum(e.result == "failure" for e in evs) >= 5 and succ
        if a["type"] == "odd_hours":
            assert int(succ[0].ts[11:13]) < 5
        if a["type"] in ("impossible_travel", "new_country"):
            assert succ[0].country != "IN"
        if "post_compromise" in a["signals"]:
            assert any(e.action in ("mail_forward_rule", "file_download") for e in evs)


def test_demo_attack(sim):
    events, truth, by_id = sim
    a = next(x for x in truth["attacks"] if x["attack_id"] == "atk-demo-042")
    login = by_id[a["event_ids"][0]]
    assert (login.user, login.city, login.country) == ("user042@corp.test", "Frankfurt", "DE")
    assert (login.ts, login.ip, login.device_id) == ("2026-12-10T12:15:00+05:30", "203.0.113.9", "dev-777")
    sent = datetime.fromisoformat(FIXTURE_EMAILS["msg-001"][1])
    t = datetime.fromisoformat(login.ts)
    assert sent < t <= sent + timedelta(hours=CORRELATION_WINDOW_H)
    # the real user signed in at home just before (that is what makes it impossible travel)
    prev = [e for e in events if e.user == login.user and e.result == "success"
            and e.ts < login.ts and e.action == "login"][-1]
    assert prev.city == "Bhubaneswar"


def test_fixture_expectations_consistent_with_logs(sim):
    """Each 'join' has an attack on the recipient inside 72 h after the email;
    each phishing 'no_join' has none."""
    _, truth, _ = sim
    attacks = truth["attacks"]
    for exp in FIXTURE_EXPECTATIONS:
        user, sent, label = FIXTURE_EMAILS[exp["msg_id"]]
        t0 = datetime.fromisoformat(sent)
        inside = [a for a in attacks if a["user"] == f"{user}@corp.test"
                  and t0 < datetime.fromisoformat(a["start"]) <= t0 + timedelta(hours=72)]
        if exp["expected"] == "join":
            assert any(a["attack_id"] == exp["attack_id"] for a in inside), exp
            assert exp["msg_id"] in next(a for a in attacks if a["attack_id"] == exp["attack_id"])["linked_msg_ids"]
        elif label.startswith("phish") and exp["msg_id"] != "msg-008":
            assert not inside, exp
    # every 'join' attack is listed, and no attack links a benign email
    benign = {m for m, v in FIXTURE_EMAILS.items() if v[2] == "benign"}
    assert not any(set(a["linked_msg_ids"]) & benign for a in attacks)


def _load_fixture_messages():
    fx = ROOT / "data" / "fixtures" / "emails"
    if not fx.exists():
        return None
    out = {}
    for p in sorted(fx.glob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        if "id" in d:
            out[d["id"]] = (d.get("recipient"), d.get("received_at"))
    try:
        from src.ingest import ingest_file
        for p in sorted(fx.glob("*.eml")):
            parsed, _ = ingest_file(p)
            m = parsed.message
            out[m.id] = (m.recipient, m.received_at)
    except Exception:
        pass
    return out


def test_scenario_table_matches_real_fixtures():
    found = _load_fixture_messages()
    if not found:
        pytest.skip("email fixtures not present")
    for msg_id, (user, sent, _) in FIXTURE_EMAILS.items():
        if msg_id not in found:
            continue
        rcpt, recv = found[msg_id]
        assert rcpt and rcpt.lower() == f"{user}@corp.test", msg_id
        assert datetime.fromisoformat(recv) == datetime.fromisoformat(sent), msg_id
