"""Hand-written attack scenarios tied to the email fixtures.

These exist so that Phase 4 (correlation) can be measured on both kinds of
answer: emails that SHOULD be joined to a login anomaly, and emails that
should NOT (benign email, no anomaly, anomaly before the email, anomaly
outside the 72-hour window, anomaly next to a benign email).

Times are IST (+05:30). The fixture table below copies recipient and
received_at from data/fixtures; tests/test_logsim.py checks they still match.
"""
from __future__ import annotations

CORRELATION_WINDOW_H = 72

# msg_id -> (recipient local part, received_at, fixture label)
FIXTURE_EMAILS: dict[str, tuple[str, str, str]] = {
    "msg-001": ("user042", "2026-12-10T10:02:00+05:30", "phish_qr"),
    "msg-002": ("user011", "2026-12-10T11:15:00+05:30", "phish_qr"),
    "msg-003": ("user023", "2026-12-10T12:40:00+05:30", "phish_qr"),
    "msg-004": ("user031", "2026-12-10T13:05:00+05:30", "phish_qr"),
    "msg-005": ("user058", "2026-12-10T14:20:00+05:30", "phish_qr"),
    "msg-006": ("user064", "2026-12-10T15:00:00+05:30", "phish_qr"),
    "msg-007": ("user070", "2026-12-10T15:30:00+05:30", "qr_nonurl"),
    "msg-008": ("user042", "2026-12-10T16:00:00+05:30", "phish_qr"),
    "msg-009": ("user042", "2026-12-10T10:30:00+05:30", "phish_link"),
    "msg-010": ("user042", "2026-12-10T09:00:00+05:30", "benign"),
    "msg-011": ("user019", "2026-12-10T09:30:00+05:30", "benign"),
    "msg-012": ("user017", "2026-12-10T17:10:00+05:30", "phish_qr"),
}

# Each scripted attack: the generator turns it into concrete LogEvents.
#   kind     one of the attack builders in generator.py
#   at       time of the first attacker event
#   linked   fixture emails this attack really follows (ground truth for Phase 4)
#   extra    builder parameters
SCRIPTED_ATTACKS: list[dict] = [
    {   # THE DEMO: QR phish at 10:02, attacker signs in from Frankfurt at 12:15,
        # 25 minutes after the real user signed in at home in Bhubaneswar,
        # then sets up mailbox forwarding to an outside address.
        "attack_id": "atk-demo-042",
        "user": "user042",
        "kind": "impossible_travel",
        "at": "2026-12-10T12:15:00+05:30",
        "linked": ["msg-001", "msg-009"],
        "extra": {
            "anchor_minutes_before": 25,
            "city": "Frankfurt",
            "ip": "203.0.113.9",
            "device_id": "dev-777",
            "post_action": "mail_forward_rule",
            "post_after_min": 16,
            "forward_to": "archive-sync@mailbox-relay.example",
        },
        "note": "Demo. Follows msg-001 (QR, 2h13m earlier) and msg-009 (plain link). "
                "msg-010 is benign and msg-008 arrives after the attack, so neither should join.",
    },
    {
        "attack_id": "atk-fx-023",
        "user": "user023",
        "kind": "failure_burst",
        "at": "2026-12-11T09:20:00+05:30",
        "linked": ["msg-003"],
        "extra": {"failures": 7},
        "note": "Password spraying succeeds about 20.7 h after the QR phish.",
    },
    {
        "attack_id": "atk-fx-058",
        "user": "user058",
        "kind": "post_compromise",
        "at": "2026-12-10T18:05:00+05:30",
        "linked": ["msg-005"],
        "extra": {"post_action": "file_download", "files": 640, "post_after_min": 17},
        "note": "New-device sign-in, then a 640-file download, 3h45m after the phish.",
    },
    {
        "attack_id": "atk-fx-011",
        "user": "user011",
        "kind": "new_country",
        "at": "2026-12-10T22:40:00+05:30",
        "linked": ["msg-002"],
        "extra": {"city": "Seoul", "new_device": True, "quiet_before_h": 7},
        "note": "Real compromise after a phish that Phase 2 scores below threshold, "
                "so Phase 4 is expected to miss this join unless it uses unflagged emails.",
    },
    {
        "attack_id": "atk-fx-019",
        "user": "user019",
        "kind": "new_device",
        "at": "2026-12-10T13:00:00+05:30",
        "linked": [],
        "extra": {},
        "note": "Unrelated anomaly 3.5 h after a BENIGN email (msg-011): must not join.",
    },
    {
        "attack_id": "atk-fx-017a",
        "user": "user017",
        "kind": "odd_hours",
        "at": "2026-12-09T02:40:00+05:30",
        "linked": [],
        "extra": {},
        "note": "Anomaly BEFORE msg-012 (17:10 on 10 Dec): must not join.",
    },
    {
        "attack_id": "atk-fx-017b",
        "user": "user017",
        "kind": "odd_hours",
        "at": "2026-12-14T02:20:00+05:30",
        "linked": [],
        "extra": {},
        "note": "Anomaly 81 h after msg-012, outside the 72 h window: must not join.",
    },
]

# What Phase 4 should do with each fixture email (by construction of the logs).
#   expected: "join" = attach to attack_id; "no_join" = stay on its own / not an incident
FIXTURE_EXPECTATIONS: list[dict] = [
    {"msg_id": "msg-001", "expected": "join", "attack_id": "atk-demo-042",
     "why": "QR phish; attacker login 2h13m later"},
    {"msg_id": "msg-009", "expected": "join", "attack_id": "atk-demo-042",
     "why": "plain-link phish to the same user 1h45m before the same attacker login"},
    {"msg_id": "msg-008", "expected": "no_join", "attack_id": None,
     "why": "arrives at 16:00, after the attack; no later anomaly for user042"},
    {"msg_id": "msg-010", "expected": "no_join", "attack_id": None,
     "why": "benign email; must stay out of the incident"},
    {"msg_id": "msg-003", "expected": "join", "attack_id": "atk-fx-023",
     "why": "failure burst then success about 20.7 h later"},
    {"msg_id": "msg-005", "expected": "join", "attack_id": "atk-fx-058",
     "why": "new device then bulk download 3h45m later"},
    {"msg_id": "msg-002", "expected": "join", "attack_id": "atk-fx-011",
     "why": "real compromise, but Phase 2 misses this link (a known miss)"},
    {"msg_id": "msg-004", "expected": "no_join", "attack_id": None,
     "why": "flagged phish with no anomaly: stays a separate lower-severity alert"},
    {"msg_id": "msg-006", "expected": "no_join", "attack_id": None,
     "why": "phish with no anomaly"},
    {"msg_id": "msg-007", "expected": "no_join", "attack_id": None,
     "why": "non-URL QR, no anomaly"},
    {"msg_id": "msg-011", "expected": "no_join", "attack_id": None,
     "why": "benign email; user019 has an unrelated anomaly 3.5 h later"},
    {"msg_id": "msg-012", "expected": "no_join", "attack_id": None,
     "why": "user017 anomalies are 38 h before and 81 h after: none inside the window"},
]
