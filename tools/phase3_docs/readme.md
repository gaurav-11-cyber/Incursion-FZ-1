## Phase 3: simulated logs and login anomalies

The log simulator writes 30 days of sign-ins for 100 invented users (seed 2027) and injects 43
known attacks, including the demo: user042 signs in from Frankfurt at 12:15 on 10 Dec, two
hours after the QR phishing email, then creates a forwarding rule. Six readable rules and an
IsolationForest turn suspicious events into `Alert`s with plain reasons, for example
"Frankfurt login 25 minutes after Bhubaneswar login (7,385 km, about 17,725 km/h)".

```
python -m src.logsim --seed 2027 --out data/logs
python -m src.anomaly
python -m pytest -q tests/test_logsim.py tests/test_anomaly.py
```

Held-out seeds 101-105: recall 98.1 %, event-level false-positive rate 0.7 %, but about
55 % of alerts are false. The logs are simulated, so these numbers show the method works on
known patterns, not real-world performance. Details: `reports/phase3_report.md` and
`docs/DATA_AND_ASSUMPTIONS.md`.
