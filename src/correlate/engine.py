from __future__ import annotations

import math
from bisect import bisect_left
from collections import defaultdict
from urllib.parse import urlsplit

from .chains import build_chains, enrich_alerts
from .config import CorrelateConfig
from .narrative import build_incident

POST_COMPROMISE_WORDS = ("forward", "download", "inbox rule", "inbox_rule", "mailbox rule", "mfa", "export", "oauth", "consent")


def url_host(url: str | None) -> str:
    if not url:
        return ""
    url = url.replace("[.]", ".").replace("hxxps://", "https://").replace("hxxp://", "http://")
    try:
        return (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


def is_post_compromise(ev: dict | None, alert: dict | None, cfg: CorrelateConfig) -> bool:
    if ev:
        action = str(ev.get("action") or "").lower()
        if action and not any(w in action for w in cfg.login_actions):
            return True
    text = " ".join(str(r) for r in (alert or {}).get("reasons", [])).lower()
    return any(w in text for w in POST_COMPROMISE_WORDS)


class Correlator:
    def __init__(self, events: list[dict], alerts: list[dict], cfg: CorrelateConfig | None = None):
        self.cfg = cfg or CorrelateConfig()
        self.events = events
        self.events_by_id = {e["event_id"]: e for e in events}
        self.events_by_user: dict[str, list[dict]] = defaultdict(list)
        for e in events:
            self.events_by_user[e["user"]].append(e)
        for lst in self.events_by_user.values():
            lst.sort(key=lambda e: e["_ts"])
        self._user_ts = {u: [e["_ts"] for e in lst] for u, lst in self.events_by_user.items()}

        self.alerts = enrich_alerts(alerts, self.events_by_id)
        self.chains = build_chains(self.alerts, self.cfg)

        self.alert_infra: dict[tuple[str, str], set[str]] = defaultdict(set)
        for a in self.alerts:
            ev = a["_event"]
            if ev:
                if ev.get("ip"):
                    self.alert_infra[("ip", ev["ip"])].add(a["user"])
                if ev.get("device_id"):
                    self.alert_infra[("device", ev["device_id"])].add(a["user"])

    def baseline(self, user: str, before) -> list[dict]:
        idx = bisect_left(self._user_ts.get(user, []), before)
        return self.events_by_user.get(user, [])[:idx]

    def trail_evidence(self, msg: dict, link: dict | None, chain: dict) -> dict:
        w = self.cfg.trail_weights
        base = self.baseline(chain["user"], msg["_ts"])
        seen_dev = {e.get("device_id") for e in base}
        seen_ip = {e.get("ip") for e in base}
        seen_cc = {e.get("country") for e in base}
        have_base = bool(base)

        novel_devices = sorted(d for d in chain["devices"] if d not in seen_dev) if have_base else []
        novel_ips = sorted(i for i in chain["ips"] if i not in seen_ip) if have_base else []
        novel_cc = sorted(c for c in chain["countries"] if c not in seen_cc) if have_base else []

        post = [a for a in chain["alerts"] if is_post_compromise(a["_event"], a, self.cfg)]
        multi = len(chain["events"]) >= 2

        shared_users = set()
        for kind, vals in (("ip", novel_ips), ("device", novel_devices)):
            for v in vals:
                shared_users |= self.alert_infra.get((kind, v), set())
        shared_users.discard(chain["user"])

        host = url_host((link or {}).get("url"))
        domain_hit = False
        if host:
            for e in chain["events"]:
                blob = " ".join(str(e.get(k) or "") for k in ("detail", "user_agent", "action")).lower()
                if host in blob:
                    domain_hit = True
                    break

        signals = {
            "novel_device": bool(novel_devices),
            "novel_ip": bool(novel_ips),
            "novel_country": bool(novel_cc),
            "post_compromise": bool(post),
            "multi_event_chain": multi,
            "shared_infra": bool(shared_users),
            "link_domain_in_trail": domain_hit,
        }
        score = min(1.0, sum(w[k] for k, on in signals.items() if on))
        return {
            "score": round(score, 4),
            "signals": signals,
            "novel_devices": novel_devices,
            "novel_ips": novel_ips,
            "novel_countries": novel_cc,
            "post_compromise_alerts": [a["alert_id"] for a in post],
            "shared_with_users": sorted(shared_users),
        }

    def score_pair(self, msg: dict, link: dict | None, chain: dict) -> dict | None:
        cfg = self.cfg
        if chain["user"] != msg["recipient"]:
            return None
        dt_h = (chain["start"] - msg["_ts"]).total_seconds() / 3600.0
        if dt_h <= 0 or dt_h > cfg.window_h:
            return None
        link_score = float((link or {}).get("final_score", 0.0))
        flagged = bool((link or {}).get("flagged", False))
        time_score = math.exp(-dt_h / cfg.time_tau_h)
        trail = self.trail_evidence(msg, link, chain)
        total = cfg.w_link * link_score + cfg.w_time * time_score + cfg.w_trail * trail["score"]

        if flagged:
            joined = total >= cfg.join_threshold and trail["score"] >= cfg.min_trail
            path = "flagged_link"
        else:
            joined = (
                link is not None
                and link_score >= cfg.rescue_link_floor
                and dt_h <= cfg.rescue_window_h
                and trail["score"] >= cfg.rescue_trail
                and total >= cfg.join_threshold * 0.8
            )
            path = "rescued_by_trail"
        return {
            "msg_id": msg["id"],
            "chain_id": chain["chain_id"],
            "dt_h": round(dt_h, 3),
            "link_score": round(link_score, 4),
            "flagged": flagged,
            "time_score": round(time_score, 4),
            "trail": trail,
            "score": round(total, 4),
            "joined": joined,
            "path": path if joined else None,
        }

    def correlate(self, messages: dict[str, dict], link_scores: dict[str, dict]) -> dict:
        chains_by_user: dict[str, list[dict]] = defaultdict(list)
        for c in self.chains:
            chains_by_user[c["user"]].append(c)

        candidates = []
        for mid, msg in sorted(messages.items()):
            link = link_scores.get(mid)
            for chain in chains_by_user.get(msg["recipient"], []):
                pair = self.score_pair(msg, link, chain)
                if pair:
                    candidates.append(pair)

        best_for_msg: dict[str, dict] = {}
        for p in candidates:
            if p["joined"] and (p["msg_id"] not in best_for_msg or p["score"] > best_for_msg[p["msg_id"]]["score"]):
                best_for_msg[p["msg_id"]] = p

        joined_by_chain: dict[str, list[dict]] = defaultdict(list)
        for p in best_for_msg.values():
            joined_by_chain[p["chain_id"]].append(p)

        chain_index = {c["chain_id"]: c for c in self.chains}
        incidents = []
        for n, (cid, pairs) in enumerate(sorted(joined_by_chain.items(), key=lambda kv: chain_index[kv[0]]["start"]), 1):
            pairs.sort(key=lambda p: messages[p["msg_id"]]["_ts"])
            incidents.append(build_incident(
                f"inc-{n}", chain_index[cid], pairs, messages, link_scores, self, self.cfg,
            ))

        joined_alerts = {a for inc in incidents for a in inc["alerts"]}
        email_alerts = [email_alert(messages[m], link_scores[m]) for m in sorted(link_scores)
                        if m in messages and link_scores[m]["flagged"]]
        standalone = [a for a in email_alerts if a["alert_id"] not in joined_alerts]
        for a in self.alerts:
            if a["alert_id"] not in joined_alerts:
                standalone.append({k: v for k, v in a.items() if not k.startswith("_")} | {"severity": "low", "status": "standalone"})
        for a in standalone:
            a.setdefault("status", "standalone")
            if a.get("kind") == "qr_phish":
                a["severity"] = "medium"

        raw = len(email_alerts) + len(self.alerts)
        return {
            "incidents": incidents,
            "standalone_alerts": standalone,
            "candidates": candidates,
            "stats": {
                "raw_alerts": raw,
                "email_alerts": len(email_alerts),
                "login_alerts": len(self.alerts),
                "incidents": len(incidents),
                "standalone": len(standalone),
                "items_after": len(incidents) + len(standalone),
                "alert_reduction": round(raw / max(1, len(incidents) + len(standalone)), 3),
                "chains": len(self.chains),
            },
        }


def email_alert(msg: dict, link: dict) -> dict:
    return {
        "alert_id": f"al-{msg['id']}",
        "kind": "qr_phish",
        "user": msg["recipient"],
        "ts": msg["received_at"],
        "score": round(float(link["final_score"]), 4),
        "reasons": list(link.get("top_reasons", []))[:5],
        "evidence_ref": msg["id"],
    }
