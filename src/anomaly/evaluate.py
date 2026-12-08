"""Score the detectors against the simulator's ground truth.

Definitions (also written into the report):
- An attack is CAUGHT if at least one alert points at one of its events.
- Recall per signal: of the attacks that contain signal X (e.g. new_country),
  how many were hit by the detector for X itself. This checks each rule.
- Recall per attack type: of the attacks of type X, how many were caught by
  ANY detector. This is what an analyst would see.
- A FALSE ALERT is an alert whose event is not part of any injected attack.
- False-alert share = false alerts / all alerts   (= 1 - precision)
- Event-level FPR   = false alerts / normal events (events not in any attack)
- False alerts per 100 user-days, to give a feel for analyst workload.

The thresholds in detectors.THRESHOLDS were set before this evaluation was
run and are not tuned on it. Normal-behaviour noise (trips, late sign-ins,
laptop swaps) was written into the simulator independently of the detectors.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from src.anomaly.detectors import DETECTORS, THRESHOLDS, Hit, detect
from src.common.schemas import Alert, LogEvent


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def evaluate(events: list[LogEvent], truth: dict, alerts: list[Alert], hits: list[Hit]) -> dict:
    attack_of: dict[str, str] = {}
    for a in truth["attacks"]:
        for eid in a["event_ids"]:
            attack_of[eid] = a["attack_id"]
    alerted = {al.evidence_ref for al in alerts}
    hit_by_det: dict[str, set] = defaultdict(set)
    for h in hits:
        hit_by_det[h.detector].add(h.event_id)

    per_attack = []
    for a in truth["attacks"]:
        evs = set(a["event_ids"])
        fired = sorted(d for d in DETECTORS if evs & hit_by_det[d])
        per_attack.append({
            "attack_id": a["attack_id"], "user": a["user"], "type": a["type"],
            "start": a["start"], "signals": a["signals"],
            "caught": bool(evs & alerted), "detectors_fired": fired,
            "signals_missed": [s for s in a["signals"] if s not in fired],
        })

    by_type: dict[str, dict] = {}
    for t in sorted({a["type"] for a in per_attack}):
        rows = [a for a in per_attack if a["type"] == t]
        c = sum(a["caught"] for a in rows)
        by_type[t] = {"attacks": len(rows), "caught": c, "recall": _ratio(c, len(rows))}

    by_signal: dict[str, dict] = {}
    for s in [d for d in DETECTORS if d != "isolation_forest"]:
        rows = [a for a in per_attack if s in a["signals"]]
        c = sum(s in a["detectors_fired"] for a in rows)
        by_signal[s] = {"attacks_with_signal": len(rows), "detected_by_this_rule": c,
                        "recall": _ratio(c, len(rows))}

    n_attack_events = len(attack_of)
    n_normal = len(events) - n_attack_events
    false_alerts = [al for al in alerts if al.evidence_ref not in attack_of]
    true_alerts = len(alerts) - len(false_alerts)
    users = {e.user for e in events}
    user_days = len(users) * (truth.get("days") or 30)

    per_detector = {}
    for d in DETECTORS:
        ids = hit_by_det[d]
        tp = sum(1 for i in ids if i in attack_of)
        per_detector[d] = {"hits": len(ids), "on_attack_events": tp, "false_hits": len(ids) - tp,
                           "precision": _ratio(tp, len(ids)),
                           "attacks_touched": sum(d in a["detectors_fired"] for a in per_attack)}
    iso = per_detector["isolation_forest"]
    iso["recall_any_attack"] = _ratio(iso["attacks_touched"], len(per_attack))

    false_reasons = Counter()
    for al in false_alerts:
        for r in al.reasons:
            false_reasons[r.split(" ")[0] if r[0].isdigit() else r.split("(")[0].strip()[:60]] += 1

    caught = sum(a["caught"] for a in per_attack)
    return {
        "seed": truth["seed"],
        "config_fingerprint": truth.get("config_fingerprint"),
        "thresholds": THRESHOLDS,
        "dataset": {"events": len(events), "attack_events": n_attack_events,
                    "normal_events": n_normal, "users": len(users),
                    "attacks": len(per_attack)},
        "overall": {
            "attacks": len(per_attack), "caught": caught,
            "recall": _ratio(caught, len(per_attack)),
            "alerts": len(alerts), "true_alerts": true_alerts,
            "false_alerts": len(false_alerts),
            "false_alert_share": _ratio(len(false_alerts), len(alerts)),
            "event_fpr": _ratio(len(false_alerts), n_normal),
            "false_alerts_per_100_user_days": round(100 * len(false_alerts) / user_days, 3),
        },
        "recall_by_attack_type": by_type,
        "recall_by_signal": by_signal,
        "per_detector": per_detector,
        "missed_attacks": [a for a in per_attack if not a["caught"]],
        "partly_missed_signals": [a for a in per_attack if a["caught"] and a["signals_missed"]],
        "false_alert_examples": [al.to_dict() for al in false_alerts[:10]],
        "per_attack": per_attack,
    }


HELDOUT_SEEDS = [101, 102, 103, 104, 105]


def evaluate_heldout(seeds: list[int] = HELDOUT_SEEDS) -> dict:
    """Same simulator settings, fresh seeds that were never inspected while
    building the detectors. Pooled counts give the headline numbers."""
    from src.logsim.config import SimConfig
    from src.logsim.generator import LogSimulator

    pooled = Counter()
    type_c: dict[str, Counter] = defaultdict(Counter)
    per_seed = []
    for s in seeds:
        cfg = SimConfig(seed=s)
        events, truth = LogSimulator(cfg).run()
        truth["days"] = cfg.days
        alerts, hits = detect(events, seed=s)
        m = evaluate(events, truth, alerts, hits)
        o = m["overall"]
        per_seed.append({"seed": s, "recall": o["recall"], "false_alert_share": o["false_alert_share"],
                         "event_fpr": o["event_fpr"], "alerts": o["alerts"]})
        for k in ("attacks", "caught", "alerts", "false_alerts"):
            pooled[k] += o[k]
        pooled["normal_events"] += m["dataset"]["normal_events"]
        pooled["user_days"] += m["dataset"]["users"] * cfg.days
        for t, r in m["recall_by_attack_type"].items():
            type_c[t]["attacks"] += r["attacks"]
            type_c[t]["caught"] += r["caught"]
    return {
        "seeds": seeds,
        "pooled": {
            "attacks": pooled["attacks"], "caught": pooled["caught"],
            "recall": _ratio(pooled["caught"], pooled["attacks"]),
            "alerts": pooled["alerts"], "false_alerts": pooled["false_alerts"],
            "false_alert_share": _ratio(pooled["false_alerts"], pooled["alerts"]),
            "event_fpr": _ratio(pooled["false_alerts"], pooled["normal_events"]),
            "false_alerts_per_100_user_days": round(100 * pooled["false_alerts"] / pooled["user_days"], 3),
        },
        "recall_by_attack_type": {t: {"attacks": c["attacks"], "caught": c["caught"],
                                      "recall": _ratio(c["caught"], c["attacks"])}
                                  for t, c in sorted(type_c.items())},
        "per_seed": per_seed,
    }


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def render_markdown(m: dict, demo: Alert | None) -> str:
    o = m["overall"]
    L = ["# Phase 3 report: simulated logs and login-anomaly detectors", "",
         "> All numbers come from **simulated** logs whose behaviour we invented. "
         "They show the detectors find the patterns we injected; they do **not** "
         "predict detection or false-alarm rates on real logs.", "",
         f"Seed `{m['seed']}`, config fingerprint `{m['config_fingerprint']}`. "
         f"Regenerate with `python -m src.logsim --seed {m['seed']}` then `python -m src.anomaly.evaluate`.", "",
         "## Dataset", "",
         f"- {m['dataset']['users']} users, {m['dataset']['events']} events "
         f"({m['dataset']['attack_events']} attack events, {m['dataset']['normal_events']} normal)",
         f"- {m['dataset']['attacks']} injected attacks", ""]
    h = m.get("heldout")
    if h:
        p = h["pooled"]
        L += ["## Headline: held-out seeds (never inspected during development)", "",
              f"Seeds {', '.join(map(str, h['seeds']))}, same settings, pooled.", "",
              "| Metric | Value |", "|---|---|",
              f"| Recall (attacks caught) | {p['caught']} / {p['attacks']} = {_pct(p['recall'])} |",
              f"| False-alert share | {p['false_alerts']} / {p['alerts']} = {_pct(p['false_alert_share'])} |",
              f"| Event-level false-positive rate | {_pct(p['event_fpr'])} |",
              f"| False alerts per 100 user-days | {p['false_alerts_per_100_user_days']} |", "",
              "| Attack type | Attacks | Caught | Recall |", "|---|---|---|---|"]
        for t, r in h["recall_by_attack_type"].items():
            L.append(f"| {t} | {r['attacks']} | {r['caught']} | {_pct(r['recall'])} |")
        L += ["", "| Seed | Recall | False-alert share | Event FPR | Alerts |", "|---|---|---|---|---|"]
        for r in h["per_seed"]:
            L.append(f"| {r['seed']} | {_pct(r['recall'])} | {_pct(r['false_alert_share'])} | "
                     f"{_pct(r['event_fpr'])} | {r['alerts']} |")
        L.append("")
    L += [f"## Demo dataset, seed {m['seed']} (development seed: its errors were inspected once, "
          "and the odd-hours window was changed after that)", "",
          "## Overall", "",
         "| Metric | Value |", "|---|---|",
         f"| Attacks caught (recall) | {o['caught']} / {o['attacks']} = {_pct(o['recall'])} |",
         f"| Alerts raised | {o['alerts']} ({o['true_alerts']} true, {o['false_alerts']} false) |",
         f"| False-alert share (false / all alerts) | {_pct(o['false_alert_share'])} |",
         f"| Event-level false-positive rate (false alerts / normal events) | {_pct(o['event_fpr'])} |",
         f"| False alerts per 100 user-days | {o['false_alerts_per_100_user_days']} |", "",
         "## Recall by attack type (caught by any detector)", "",
         "| Attack type | Attacks | Caught | Recall |", "|---|---|---|---|"]
    for t, r in m["recall_by_attack_type"].items():
        L.append(f"| {t} | {r['attacks']} | {r['caught']} | {_pct(r['recall'])} |")
    L += ["", "## Recall by signal (did the matching rule itself fire?)", "",
          "| Signal / rule | Attacks with this signal | Rule fired | Recall |", "|---|---|---|---|"]
    for s, r in m["recall_by_signal"].items():
        L.append(f"| {s} | {r['attacks_with_signal']} | {r['detected_by_this_rule']} | {_pct(r['recall'])} |")
    L += ["", "## Per detector", "",
          "| Detector | Hits | On attack events | False hits | Precision |", "|---|---|---|---|---|"]
    for d, r in m["per_detector"].items():
        L.append(f"| {d} | {r['hits']} | {r['on_attack_events']} | {r['false_hits']} | {_pct(r['precision'])} |")
    iso = m["per_detector"]["isolation_forest"]
    L += ["", f"IsolationForest alone touches {iso['attacks_touched']} of {o['attacks']} attacks "
              f"({_pct(iso['recall_any_attack'])}); it mostly duplicates the rules and adds noise, "
              "so it is shown as a supporting signal, not a primary one.", ""]
    if demo is not None:
        L += ["## Demo attack (user042, after msg-001)", "",
              f"Alert `{demo.alert_id}` at {demo.ts}, score {demo.score}, evidence `{demo.evidence_ref}`:", ""]
        L += [f"- {r}" for r in demo.reasons]
        L.append("")
    L += ["## Missed attacks", ""]
    if m["missed_attacks"]:
        for a in m["missed_attacks"]:
            L.append(f"- `{a['attack_id']}` {a['type']} on {a['user']} at {a['start']}")
    else:
        L.append("- none")
    L += ["", "## Caught, but a rule that should have fired did not", ""]
    if m["partly_missed_signals"]:
        for a in m["partly_missed_signals"]:
            L.append(f"- `{a['attack_id']}` {a['type']}: missed {', '.join(a['signals_missed'])} "
                     f"(fired: {', '.join(a['detectors_fired'])})")
    else:
        L.append("- none")
    L += ["", "## Where the false alerts come from", "",
          "Normal noise written into the simulator: business trips (new country / impossible-travel "
          "edge cases), late sign-ins (odd hours), replaced laptops (new device), and the rarest 1 % "
          "of ordinary sign-ins that IsolationForest flags by design. See `false_alert_examples` in the JSON.", "",
          "## Honest limits", "",
          "- Behaviour is invented and simple (one home city, stable hours). Real users are messier, "
          "so real false-alert rates would be higher.",
          "- The attacks are the same patterns the rules were written for, so high recall here is expected "
          "and is a check that the code works, not proof of real-world performance.",
          "- Thresholds were fixed in advance and not tuned on this data; IsolationForest is fit on the "
          "same (unlabelled) events it scores, which is normal for unsupervised outlier detection.",
          "- The first 7 days of each user are warm-up: history-based rules stay silent there.", ""]
    return "\n".join(L)


def run(events_path: str = "data/logs/auth_events.jsonl",
        truth_path: str = "data/logs/ground_truth.json",
        alerts_out: str = "data/logs/alerts.jsonl",
        reports_dir: str = "reports", heldout: bool = True) -> dict:
    from src.logsim.generator import load_events

    events = load_events(events_path)
    truth = json.loads(Path(truth_path).read_text(encoding="utf-8"))
    truth.setdefault("days", 30)
    alerts, hits = detect(events, seed=truth["seed"])
    m = evaluate(events, truth, alerts, hits)

    Path(alerts_out).parent.mkdir(parents=True, exist_ok=True)
    with Path(alerts_out).open("w", encoding="utf-8", newline="\n") as f:
        for al in alerts:
            f.write(json.dumps(al.to_dict()) + "\n")

    demo_atk = next((a for a in truth["attacks"] if a["attack_id"] == "atk-demo-042"), None)
    demo = None
    if demo_atk:
        demo = next((al for al in alerts if al.evidence_ref == demo_atk["event_ids"][0]), None)
        m["demo_alert"] = demo.to_dict() if demo else None

    if heldout:
        m["heldout"] = evaluate_heldout()

    rd = Path(reports_dir)
    rd.mkdir(parents=True, exist_ok=True)
    (rd / "phase3_anomaly_metrics.json").write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
    (rd / "phase3_report.md").write_text(render_markdown(m, demo), encoding="utf-8")
    return m


def main() -> None:
    import argparse

    p = argparse.ArgumentParser(description="Run detectors on simulated logs and save metrics")
    p.add_argument("--events", default="data/logs/auth_events.jsonl")
    p.add_argument("--truth", default="data/logs/ground_truth.json")
    p.add_argument("--alerts-out", default="data/logs/alerts.jsonl")
    p.add_argument("--reports", default="reports")
    a = p.parse_args()
    m = run(a.events, a.truth, a.alerts_out, a.reports)
    h = m["heldout"]["pooled"]
    print(f"HELD-OUT seeds {m['heldout']['seeds']}: recall={_pct(h['recall'])}  "
          f"false-alert share={_pct(h['false_alert_share'])}  event FPR={_pct(h['event_fpr'])}")
    o = m["overall"]
    print(f"demo dataset seed {m['seed']}: attacks caught {o['caught']}/{o['attacks']}  recall={_pct(o['recall'])}")
    print(f"alerts: {o['alerts']}  false: {o['false_alerts']}  "
          f"false-alert share={_pct(o['false_alert_share'])}  event FPR={_pct(o['event_fpr'])}")
    for t, r in m["recall_by_attack_type"].items():
        print(f"  {t:18s} {r['caught']}/{r['attacks']}  recall={_pct(r['recall'])}")
    if m.get("demo_alert"):
        print("demo alert:", m["demo_alert"]["alert_id"], m["demo_alert"]["reasons"])
    print(f"saved: {a.reports}/phase3_anomaly_metrics.json, {a.reports}/phase3_report.md, {a.alerts_out}")


if __name__ == "__main__":
    main()
