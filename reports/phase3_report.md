# Phase 3 report: simulated logs and login-anomaly detectors

> All numbers come from **simulated** logs whose behaviour we invented. They show the detectors find the patterns we injected; they do **not** predict detection or false-alarm rates on real logs.

Seed `2027`, config fingerprint `06eba7b59a9c225f`. Regenerate with `python -m src.logsim --seed 2027` then `python -m src.anomaly.evaluate`.

## Dataset

- 100 users, 8618 events (100 attack events, 8518 normal)
- 43 injected attacks

## Headline: held-out seeds (never inspected during development)

Seeds 101, 102, 103, 104, 105, same settings, pooled.

| Metric | Value |
|---|---|
| Recall (attacks caught) | 211 / 215 = 98.1% |
| False-alert share | 307 / 557 = 55.1% |
| Event-level false-positive rate | 0.7% |
| False alerts per 100 user-days | 2.047 |

| Attack type | Attacks | Caught | Recall |
|---|---|---|---|
| failure_burst | 35 | 35 | 100.0% |
| impossible_travel | 35 | 35 | 100.0% |
| new_country | 35 | 35 | 100.0% |
| new_device | 35 | 35 | 100.0% |
| odd_hours | 40 | 36 | 90.0% |
| post_compromise | 35 | 35 | 100.0% |

| Seed | Recall | False-alert share | Event FPR | Alerts |
|---|---|---|---|---|
| 101 | 100.0% | 54.9% | 0.7% | 113 |
| 102 | 93.0% | 53.5% | 0.6% | 101 |
| 103 | 100.0% | 55.6% | 0.8% | 115 |
| 104 | 100.0% | 57.1% | 0.8% | 119 |
| 105 | 97.7% | 54.1% | 0.7% | 109 |

## Demo dataset, seed 2027 (development seed: its errors were inspected once, and the odd-hours window was changed after that)

## Overall

| Metric | Value |
|---|---|
| Attacks caught (recall) | 42 / 43 = 97.7% |
| Alerts raised | 112 (50 true, 62 false) |
| False-alert share (false / all alerts) | 55.4% |
| Event-level false-positive rate (false alerts / normal events) | 0.7% |
| False alerts per 100 user-days | 2.067 |

## Recall by attack type (caught by any detector)

| Attack type | Attacks | Caught | Recall |
|---|---|---|---|
| failure_burst | 7 | 7 | 100.0% |
| impossible_travel | 7 | 7 | 100.0% |
| new_country | 7 | 7 | 100.0% |
| new_device | 7 | 7 | 100.0% |
| odd_hours | 8 | 7 | 87.5% |
| post_compromise | 7 | 7 | 100.0% |

## Recall by signal (did the matching rule itself fire?)

| Signal / rule | Attacks with this signal | Rule fired | Recall |
|---|---|---|---|
| impossible_travel | 7 | 7 | 100.0% |
| new_country | 14 | 14 | 100.0% |
| odd_hours | 8 | 7 | 87.5% |
| new_device | 29 | 29 | 100.0% |
| failure_burst | 7 | 7 | 100.0% |
| post_compromise | 8 | 8 | 100.0% |

## Per detector

| Detector | Hits | On attack events | False hits | Precision |
|---|---|---|---|---|
| impossible_travel | 9 | 7 | 2 | 77.8% |
| new_country | 15 | 14 | 1 | 93.3% |
| odd_hours | 28 | 8 | 20 | 28.6% |
| new_device | 34 | 29 | 5 | 85.3% |
| failure_burst | 7 | 7 | 0 | 100.0% |
| post_compromise | 10 | 8 | 2 | 80.0% |
| isolation_forest | 61 | 26 | 35 | 42.6% |

IsolationForest alone touches 26 of 43 attacks (60.5%); it mostly duplicates the rules and adds noise, so it is shown as a supporting signal, not a primary one.

## Demo attack (user042, after msg-001)

Alert `al-log-0072` at 2026-12-10T12:15:00+05:30, score 0.99, evidence `ev-007173`:

- Frankfurt login 25 minutes after Bhubaneswar login (7,385 km, about 17,725 km/h)
- Unusual combination of time, place and device (new country, travel speed)
- First login from DE in 30 days (seen recently: IN)
- Unrecognised device dev-777 (first time seen for this user)

## Missed attacks

- `atk-017` odd_hours on user081@corp.test at 2026-11-23T01:15:20+05:30

## Caught, but a rule that should have fired did not

- none

## Where the false alerts come from

Normal noise written into the simulator: business trips (new country / impossible-travel edge cases), late sign-ins (odd hours), replaced laptops (new device), and the rarest 1 % of ordinary sign-ins that IsolationForest flags by design. See `false_alert_examples` in the JSON.

## Honest limits

- Behaviour is invented and simple (one home city, stable hours). Real users are messier, so real false-alert rates would be higher.
- The attacks are the same patterns the rules were written for, so high recall here is expected and is a check that the code works, not proof of real-world performance.
- Thresholds were fixed in advance and not tuned on this data; IsolationForest is fit on the same (unlabelled) events it scores, which is normal for unsupervised outlier detection.
- The first 7 days of each user are warm-up: history-based rules stay silent there.
