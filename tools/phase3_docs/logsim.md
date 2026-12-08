## Simulated authentication logs (Phase 3)

**Plain statement first: every user, habit and attack in these logs is invented.**
The detection rates measured on them show that the detectors find the patterns we
injected. They do not predict how the detectors would perform on real logs.

### Where the files live

| File | What it holds |
|---|---|
| `data/logs/auth_events.jsonl` | one `LogEvent` per line, sorted by time |
| `data/logs/ground_truth.json` | every injected attack (id, user, type, signals, start, end, event ids, parameters, linked fixture emails), plus `fixture_expectations` for Phase 4 and each user's home city and working window |
| `data/logs/logsim_config.json` | the exact settings used for the run |
| `data/logs/alerts.jsonl` | detector output (`Alert`, kind `login_anomaly`) |
| `src/logsim/config.py` | all parameters below, with defaults |
| `src/logsim/scenarios.py` | the hand-written attacks tied to the email fixtures |

Regenerate: `python -m src.logsim --seed 2027 --out data/logs`

### Run settings

| Item | Value |
|---|---|
| Seed | `2027` (held-out evaluation seeds: 101-105) |
| Users | 100 (`user001@corp.test` ... `user100@corp.test`) |
| Days simulated | 30: 2026-11-16 to 2026-12-15, all times IST (`+05:30`) |
| Warm-up | first 7 days: no attacks injected; history-based rules stay silent |
| Events (seed 2027) | 8,618, of which 100 belong to attacks |
| Randomness | numpy `default_rng([seed, purpose, index])`: one independent stream per user and per attack |
| Reproducibility | same seed, same machine: byte-identical files (tested). The SHA-256 of `auth_events.jsonl` for seed 2027 on numpy 2.5 is `98043c22...9073e`; numpy does not promise identical random streams across major versions, so compare hashes on one machine |

### Normal behaviour (per user)

| Behaviour | Parameter |
|---|---|
| Home city | one of 12 Indian cities, uniform; user042 is fixed to Bhubaneswar (the PDF demo story) |
| Working window | start ~ Normal(9.0 h, 0.75 h), clipped to 07:00-11:30 and rounded to 15 min; length uniform 8.5-10 h |
| Weekday sign-ins | 2-5 per day, uniform times between start - 15 min and end of window |
| Weekend sign-ins | 15 % chance of 1-2 sign-ins |
| Devices | one laptop; 60 % also have a phone, used for 30 % of their sign-ins |
| IPs | office/home from `10.0.0.0/8`, phone from `100.64.0.0/10`, hotel wifi on trips from `192.0.2.0/24` |
| Password typos | 4 % of sign-ins are preceded by 1 (70 %) or 2 (30 %) failures 20-90 s earlier |
| Late sign-in | 2 % of weekdays: one sign-in 0.5-3.5 h after the window ends |
| Business trip | 15 % of users: one 2-4 day trip after warm-up; 80 % to another Indian city, 20 % abroad (Dubai, London, Singapore). Travel days have morning-only or afternoon-only sign-ins, so trips are never "impossible" |
| Replaced laptop | 5 % of users get a new laptop id from some day onwards |
| Internal forwarding rule | 5 % of users create a rule forwarding to a colleague `@corp.test` |
| Normal downloads | about 10 % of weekdays: one `file_download` of 5-120 files |
| Fixture recipients | user011, 017, 019, 023, 031, 042, 058, 064, 070 get no trips, late sign-ins or laptop swaps, so Phase 4's expected joins are unambiguous |

The noise rows exist on purpose: they give the detectors genuine false alarms to face.

### Injected attacks (seed 2027: 43 attacks)

Every attack is listed in `ground_truth.json` with its event ids. "Signals" lists every
pattern the attack really contains (a foreign attacker login is often new-country *and*
new-device), and metrics are reported both per attack type and per signal.

| Type | Count | How it is built | Signals |
|---|---|---|---|
| impossible_travel | 6 background + 1 demo | real user signs in at home; 15-90 min later a success from a foreign city (Frankfurt, Amsterdam, Ashburn, Sao Paulo, Warsaw, Seoul) on an attacker device and a `203.0.113.0/24` IP; the user's other sign-ins in that gap are removed | impossible_travel, new_country, new_device |
| new_country | 6 + 1 | weekend afternoon success from a foreign city; no sign-in by the user in the 10 h before (7 h for the scripted one), so the trip is physically possible; background ones reuse the user's own device id (stolen session) | new_country (+ new_device for the scripted one) |
| odd_hours | 6 + 2 | success between 01:00 and 04:30 from the user's own device and home IP | odd_hours |
| new_device | 6 + 1 | success in working hours, home city, unknown device, `198.51.100.0/24` IP | new_device |
| failure_burst | 6 + 1 | 5-9 failures about 30-70 s apart, then a success, from one attacker device and IP | failure_burst, new_device |
| post_compromise | 6 + 1 | new-device sign-in, then 5-30 min later either a forwarding rule to an outside `.example` address or a `file_download` of 300-900 files | new_device, post_compromise |

Background attacks hit 36 distinct users who received no fixture email, on random days after warm-up.

### Scripted scenarios for Phase 4 (correlation)

| Fixture email | Recipient | What the logs contain | Expected for Phase 4 |
|---|---|---|---|
| msg-001 10:02 QR phish (demo) | user042 | `atk-demo-042`: home login 11:50 Bhubaneswar, **12:15 Frankfurt DE, 203.0.113.9, dev-777**, 12:31 forwarding rule to an outside address | join |
| msg-009 10:30 plain-link phish | user042 | same attack | join |
| msg-008 16:00 QR phish | user042 | arrives after the attack; nothing later | no join |
| msg-010 09:00 benign | user042 | - | no join (must stay out) |
| msg-003 12:40 QR phish | user023 | `atk-fx-023`: 7 failures then success, 11 Dec 09:20 | join |
| msg-005 14:20 QR phish | user058 | `atk-fx-058`: new device 18:05, 640-file download 18:22 | join |
| msg-002 11:15 QR phish | user011 | `atk-fx-011`: Seoul KR, new device, 22:40 | join (Phase 2 misses this link, so Phase 4 is expected to miss it too) |
| msg-004 13:05 QR phish | user031 | nothing | no join: stays a lower-severity alert |
| msg-006 15:00 QR phish | user064 | nothing | no join |
| msg-007 15:30 non-URL QR | user070 | nothing | no join |
| msg-011 09:30 benign | user019 | `atk-fx-019`: unrelated new device 13:00 | no join (anomaly with no phishing email) |
| msg-012 17:10 QR phish | user017 | odd-hours anomalies 38 h **before** and 81 h **after** (outside 72 h) | no join |

The list is also in `ground_truth.json` under `fixture_expectations`. A test checks the
recipients and times against the real fixture files.

### Detectors and how they were evaluated

Thresholds (`src/anomaly/detectors.py`, `THRESHOLDS`): impossible travel > 900 km/h and
> 500 km; new country = not seen in 30 days; odd hours = more than 2 h outside the user's
own 2nd-98th percentile sign-in hour (needs 25 sign-ins of history); new device = never
seen for this user; failure burst = at least 5 failures in 15 min, then a success; bulk
download at least 200 files or 3x the user's previous largest; IsolationForest with
contamination 1 % on 7 per-sign-in features. Usual hours, devices and countries are
learned from the events, never read from the simulator settings.

Honesty notes:
- Seed 2027 is the development seed. Its errors were inspected once, and one change
  followed (odd-hours history 15 to 25 sign-ins, percentiles 5-95 to 2-98).
  **Headline numbers come from seeds 101-105**, which were never inspected.
- The held-out seeds come from the same simulator and include the same 7 scripted attacks,
  so they test for overfitting to one random draw, not to the simulator's design.
- The attacks follow the very patterns the rules were written for, so high recall is
  expected. It shows the code works, not real-world performance.
- Results (held-out, pooled): recall 98.1 %, event-level false-positive rate 0.7 %, but
  **about 55 % of alerts are false** (mostly late sign-ins flagged as odd hours, and
  IsolationForest's built-in 1 %). Full tables: `reports/phase3_report.md`.
- Attacks on the first day after warm-up can be missed by odd-hours (not enough history yet).
- No real person, IP address or domain is used. IPs come from private and documentation
  ranges; forwarding targets use `.example`.
