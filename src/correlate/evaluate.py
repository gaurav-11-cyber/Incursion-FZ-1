from __future__ import annotations

import argparse
import json
import statistics
import time
from datetime import timedelta
from pathlib import Path

from .config import CorrelateConfig
from .engine import Correlator
from .io import (REPORT_DIR, load_alerts, load_events, load_ground_truth, load_link_scores,
                 load_messages, parse_ts)


def parse_expectations(gt: dict) -> dict[str, bool]:
    fe = gt.get("fixture_expectations", {})
    out: dict[str, bool] = {}
    if isinstance(fe, dict):
        if any(k in fe for k in ("join", "no_join")):
            for m in fe.get("join", []):
                out[m] = True
            for m in fe.get("no_join", []):
                out[m] = False
        else:
            for k, v in fe.items():
                if isinstance(v, dict):
                    v = v.get("expect", v.get("expected", v.get("join")))
                out[k] = v is True or str(v).lower() in ("join", "true", "yes")
    elif isinstance(fe, list):
        for row in fe:
            mid = row.get("msg_id") or row.get("id")
            v = row.get("expect", row.get("expected", row.get("join")))
            out[mid] = v is True or str(v).lower() in ("join", "true", "yes")
    return out


def _event_ids_of(attack: dict) -> set[str]:
    ids: set[str] = set()
    for key in ("event_ids", "events", "evidence_refs", "log_event_ids"):
        for v in attack.get(key, []) or []:
            ids.add(v["event_id"] if isinstance(v, dict) else v)
    for key in ("event_id", "evidence_ref"):
        if attack.get(key):
            ids.add(attack[key])
    return ids


def attack_index(gt: dict, events: list[dict], alerts: list[dict]) -> tuple[dict[str, str], list[dict]]:
    """Map alert_id -> attack_id using event ids, alert ids, or user+time as a last resort."""
    attacks = gt.get("attacks", [])
    alert_to_attack: dict[str, str] = {}
    for i, at in enumerate(attacks):
        aid = at.get("attack_id") or at.get("id") or f"atk-{i}"
        at["_id"] = aid
        evs = _event_ids_of(at)
        alert_ids = set(at.get("alert_ids", []) or [])
        for a in alerts:
            if a.get("evidence_ref") in evs or a["alert_id"] in alert_ids:
                alert_to_attack[a["alert_id"]] = aid
        if not evs and not alert_ids:
            user = (at.get("user") or "").lower()
            start = at.get("start") or at.get("ts") or at.get("start_ts")
            end = at.get("end") or at.get("end_ts")
            if user and start:
                s = parse_ts(start)
                e = parse_ts(end) if end else s + timedelta(hours=6)
                for a in alerts:
                    if a["user"] == user and s - timedelta(minutes=1) <= a["_ts"] <= e + timedelta(minutes=1):
                        alert_to_attack[a["alert_id"]] = aid
    return alert_to_attack, attacks


def evaluate(result: dict, messages: dict, gt: dict, events: list[dict], alerts: list[dict]) -> dict:
    expect = parse_expectations(gt)
    joined_in: dict[str, dict] = {}
    for inc in result["incidents"]:
        for mid in inc["evidence"]["msg_ids"]:
            joined_in[mid] = inc

    rows = []
    correct = 0
    tp = fp = fn = tn = 0
    for mid in sorted(expect):
        exp, got = expect[mid], mid in joined_in
        ok = exp == got
        correct += ok
        tp += exp and got
        fp += (not exp) and got
        fn += exp and not got
        tn += (not exp) and not got
        rows.append({"msg_id": mid, "expected": "join" if exp else "no_join",
                     "predicted": "join" if got else "no_join", "ok": ok,
                     "incident": joined_in[mid]["incident_id"] if got else None})

    alert_to_attack, attacks = attack_index(gt, events, alerts)
    linked = {}
    for at in attacks:
        for m in at.get("linked_msg_ids", []) or []:
            linked.setdefault(m, set()).add(at["_id"])

    group_ok = group_total = 0
    pure_alerts = total_alerts = 0
    per_incident = []
    for inc in result["incidents"]:
        login_alerts = [a for a in inc["alerts"] if not a.startswith("al-msg")]
        atk = [alert_to_attack.get(a) for a in login_alerts]
        known = [x for x in atk if x]
        majority = max(set(known), key=known.count) if known else None
        pure = sum(1 for x in atk if x == majority and x is not None)
        pure_alerts += pure
        total_alerts += len(login_alerts)
        msg_ok = []
        for mid in inc["evidence"]["msg_ids"]:
            good = majority is not None and majority in linked.get(mid, set())
            msg_ok.append((mid, good))
            group_ok += good
            group_total += 1
        per_incident.append({"incident_id": inc["incident_id"], "user": inc["user"],
                             "attack": majority, "alert_purity": f"{pure}/{len(login_alerts)}",
                             "msgs": {m: g for m, g in msg_ok}})

    n = len(rows)
    in_incidents = sum(len(inc["alerts"]) for inc in result["incidents"])
    metrics = {
        "incident_alert_reduction": (f"{in_incidents} alerts -> {len(result['incidents'])} incidents "
                                     f"({in_incidents / len(result['incidents']):.1f}x)") if result["incidents"] else None,
        "fixtures_evaluated": n,
        "correlation_accuracy": round(correct / n, 4) if n else None,
        "join_precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "join_recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "join_false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "grouping_accuracy": round(group_ok / group_total, 4) if group_total else None,
        "alert_purity": round(pure_alerts / total_alerts, 4) if total_alerts else None,
        "alerts_mapped_to_attacks": len(alert_to_attack),
        **{k: result["stats"][k] for k in ("raw_alerts", "incidents", "standalone", "alert_reduction")},
    }
    return {"metrics": metrics, "per_message": rows, "per_incident": per_incident}


def measure_latency(events, alerts, messages, scores, cfg, runs: int = 20) -> dict:
    whole = []
    corr = Correlator(events, alerts, cfg)
    for _ in range(runs):
        t0 = time.perf_counter()
        corr.correlate(messages, scores)
        whole.append((time.perf_counter() - t0) * 1000)
    per_msg = []
    for mid in sorted(messages):
        one = {mid: messages[mid]}
        for _ in range(max(3, runs // 4)):
            t0 = time.perf_counter()
            corr.correlate(one, scores)
            per_msg.append((time.perf_counter() - t0) * 1000)
    q = lambda xs, p: sorted(xs)[min(len(xs) - 1, int(round(p * (len(xs) - 1))))]
    return {
        "correlate_all_ms_median": round(statistics.median(whole), 3),
        "correlate_all_ms_p95": round(q(whole, 0.95), 3),
        "per_message_ms_median": round(statistics.median(per_msg), 3),
        "per_message_ms_p95": round(q(per_msg, 0.95), 3),
        "note": "correlation stage only; Phase 5 adds ingest + scoring for end-to-end latency",
    }


def explain_table(result: dict, messages: dict, scores: dict, expect: dict[str, bool], chains: dict | None = None) -> str:
    by_msg: dict[str, list[dict]] = {}
    for p in result["candidates"]:
        by_msg.setdefault(p["msg_id"], []).append(p)
    lines = [f"{'msg':8} {'exp':7} {'got':7} {'link':>5} {'flag':4} {'best pair (chain dt_h trail total path / signals)'}"]
    joined = {m for inc in result["incidents"] for m in inc["evidence"]["msg_ids"]}
    for mid in sorted(set(messages) | set(expect)):
        s = scores.get(mid, {})
        exp = {True: "join", False: "no_join"}.get(expect.get(mid), "-")
        got = "join" if mid in joined else "no_join"
        cands = sorted(by_msg.get(mid, []), key=lambda p: -p["score"])
        if cands:
            p = cands[0]
            sig = ",".join(k for k, v in p["trail"]["signals"].items() if v) or "none"
            desc = f"{p['chain_id']} {p['dt_h']:>5.1f}h trail={p['trail']['score']:.2f} total={p['score']:.2f} {p['path'] or '-'} / {sig}"
        else:
            desc = "no login-alert chain for this user inside the window"
        mark = " " if exp in ("-", got) else "!"
        lines.append(f"{mark}{mid:7} {exp:7} {got:7} {s.get('final_score', float('nan')):5.2f} "
                     f"{'Y' if s.get('flagged') else 'n':4} {desc}")
    if chains:
        lines.append("\nchains referenced above (alert: reasons):")
        shown = set()
        for mid in sorted(by_msg):
            best = max(by_msg[mid], key=lambda p: p["score"])
            ch = chains.get(best["chain_id"])
            if not ch or ch["chain_id"] in shown:
                continue
            shown.add(ch["chain_id"])
            lines.append(f"  {ch['chain_id']} {ch['user']} start {ch['start'].isoformat()}")
            for a in ch["alerts"]:
                lines.append(f"    {a['alert_id']}: {'; '.join(str(r) for r in a.get('reasons', []))[:160]}")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Phase 4 correlation evaluation")
    ap.add_argument("--scores", type=Path)
    ap.add_argument("--threshold", type=float)
    ap.add_argument("--runs", type=int, default=20)
    args = ap.parse_args(argv)

    cfg = CorrelateConfig()
    events, alerts = load_events(), load_alerts()
    messages = load_messages()
    scores, thr = load_link_scores(args.scores, args.threshold)
    gt = load_ground_truth()

    corr = Correlator(events, alerts, cfg)
    result = corr.correlate(messages, scores)
    ev = evaluate(result, messages, gt, events, alerts)
    ev["metrics"]["latency"] = measure_latency(events, alerts, messages, scores, cfg, args.runs)
    ev["metrics"]["phase2_threshold"] = thr

    print(explain_table(result, messages, scores, parse_expectations(gt), {c["chain_id"]: c for c in corr.chains}))
    print()
    for inc in ev["per_incident"]:
        print(f"{inc['incident_id']}: {inc['user']} attack={inc['attack']} purity={inc['alert_purity']} msgs={inc['msgs']}")
    print()
    print(json.dumps(ev["metrics"], indent=2))

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "correlation_metrics.json").write_text(json.dumps(ev, indent=2, default=str))
    print(f"\nsaved {REPORT_DIR / 'correlation_metrics.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
