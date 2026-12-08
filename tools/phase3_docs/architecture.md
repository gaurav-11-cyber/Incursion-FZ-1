## Log lane: simulator and detectors (Phase 3)

```
SimConfig + seed
      |
src/logsim  ---> data/logs/auth_events.jsonl   (LogEvent per line)
      |      ---> data/logs/ground_truth.json   (attacks + fixture_expectations)
      v
src/anomaly
  RuleDetectors (one pass per user, in time order)
    impossible_travel | new_country | odd_hours | new_device | failure_burst | post_compromise
  isolation_forest_hits (IsolationForest on per-sign-in features)
  hits_to_alerts: one Alert per suspicious event, noisy-OR score, all reasons kept
      |
      +--> data/logs/alerts.jsonl   (Alert, kind="login_anomaly", evidence_ref = event_id)
      +--> reports/phase3_anomaly_metrics.json, reports/phase3_report.md
```

Shared shapes (in `src/common/schemas.py`):

- `LogEvent` gained two optional fields, agreed for Phase 3: `action` (`"login"` by default,
  or `"mail_forward_rule"` or `"file_download"`) and `detail` (e.g. `to=...`, `files=640`).
  Older code that builds a LogEvent without them still works.
- `Alert` is unchanged. Post-compromise actions also use `kind="login_anomaly"`; the reason text says what happened.

What Phase 4 gets:

- `alerts.jsonl`: user, time, score, reasons, and `evidence_ref` pointing at the event.
- `auth_events.jsonl`: the event behind each alert, with IP, device and user agent for the
  "shared trail" link (the demo's forwarding rule shares IP 203.0.113.9 and device dev-777
  with the Frankfurt login).
- `ground_truth.json` → `attacks[].linked_msg_ids` and `fixture_expectations`: the answer key
  for measuring correct joins and correct non-joins.

Commands: `python -m src.logsim --seed 2027`, then `python -m src.anomaly`.
