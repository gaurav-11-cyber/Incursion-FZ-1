from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from .config import CorrelateConfig


def enrich_alerts(alerts: list[dict], events_by_id: dict[str, dict]) -> list[dict]:
    out = []
    for a in alerts:
        a = dict(a)
        a["_event"] = events_by_id.get(a.get("evidence_ref"))
        out.append(a)
    return out


def _trail_keys(ev: dict | None) -> set[tuple[str, str]]:
    if not ev:
        return set()
    keys = set()
    if ev.get("ip"):
        keys.add(("ip", ev["ip"]))
    if ev.get("device_id"):
        keys.add(("device", ev["device_id"]))
    return keys


def build_chains(alerts: list[dict], cfg: CorrelateConfig) -> list[dict]:
    """Group a user's login alerts that share an IP or device within chain_gap_h."""
    by_user: dict[str, list[dict]] = defaultdict(list)
    for a in alerts:
        if a.get("kind", "login_anomaly") == "login_anomaly":
            by_user[a["user"]].append(a)

    chains = []
    gap = timedelta(hours=cfg.chain_gap_h)
    for user, items in by_user.items():
        items.sort(key=lambda a: a["_ts"])
        parent = list(range(len(items)))

        def find(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        for i in range(len(items)):
            ki = _trail_keys(items[i]["_event"]) | {("event", items[i].get("evidence_ref"))}
            for j in range(i + 1, len(items)):
                if items[j]["_ts"] - items[i]["_ts"] > gap:
                    break
                kj = _trail_keys(items[j]["_event"]) | {("event", items[j].get("evidence_ref"))}
                if ki & kj:
                    parent[find(j)] = find(i)

        groups: dict[int, list[dict]] = defaultdict(list)
        for i, a in enumerate(items):
            groups[find(i)].append(a)

        for members in groups.values():
            members.sort(key=lambda a: a["_ts"])
            evs = {}
            for a in members:
                if a["_event"]:
                    evs[a["_event"]["event_id"]] = a["_event"]
            chains.append({
                "user": user,
                "alerts": members,
                "events": sorted(evs.values(), key=lambda e: e["_ts"]),
                "start": members[0]["_ts"],
                "end": members[-1]["_ts"],
                "ips": {e["ip"] for e in evs.values() if e.get("ip")},
                "devices": {e["device_id"] for e in evs.values() if e.get("device_id")},
                "countries": {e["country"] for e in evs.values() if e.get("country")},
            })
    chains.sort(key=lambda c: (c["start"], c["user"]))
    for i, c in enumerate(chains, 1):
        c["chain_id"] = f"ch-{i:04d}"
    return chains
