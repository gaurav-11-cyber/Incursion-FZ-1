from __future__ import annotations

import re

from .config import CorrelateConfig


def defang(text: str | None) -> str:
    if not text:
        return ""
    s = str(text)
    if "[.]" in s or s.lower().startswith(("hxxp", "hxxps")):
        return s
    m = re.match(r"^([a-z][a-z0-9+.-]*://)?([^/?#]*)(.*)$", s, flags=re.I)
    scheme, host, rest = m.group(1) or "", m.group(2), m.group(3)
    scheme = re.sub(r"^http", "hxxp", scheme, flags=re.I)
    return scheme + host.replace(".", "[.]") + rest


def defang_ip(ip: str | None) -> str:
    if not ip:
        return ""
    parts = ip.rsplit(".", 1)
    return f"{parts[0]}[.]{parts[1]}" if len(parts) == 2 else ip


def short_user(user: str) -> str:
    return user.split("@")[0]


def fmt_gap(hours: float) -> str:
    mins = int(round(hours * 60))
    if mins < 60:
        return f"{mins} min"
    h, m = divmod(mins, 60)
    return f"{h} h {m:02d} min" if m else f"{h} h"


def hhmm(dt) -> str:
    return dt.strftime("%d %b %H:%M")


ACTION_TAGS = (
    ("forward", "T1114.003"),
    ("inbox", "T1564.008"),
    ("rule", "T1564.008"),
    ("download", "T1530"),
    ("export", "T1530"),
    ("mfa", "T1556.006"),
)


def event_phrase(ev: dict) -> str:
    action = str(ev.get("action") or "login")
    where = ", ".join(x for x in (ev.get("city"), ev.get("country")) if x)
    res = ev.get("result", "")
    detail = ev.get("detail")
    head = action.replace("_", " ")
    if res and res != "success" and "login" in head:
        head = f"{head} ({res})"
    bits = [head.capitalize()]
    if where:
        bits.append(f"from {where}")
    if ev.get("ip"):
        bits.append(f"IP {defang_ip(ev['ip'])}")
    if ev.get("device_id"):
        bits.append(f"device {ev['device_id']}")
    if detail:
        bits.append(f"({detail})")
    return " ".join(bits)


def build_incident(inc_id, chain, pairs, messages, link_scores, correlator, cfg: CorrelateConfig) -> dict:
    user = chain["user"]
    first_msg = messages[pairs[0]["msg_id"]]
    best = max(pairs, key=lambda p: p["score"])
    trail = best["trail"]
    novel = set(trail["novel_ips"]) | set(trail["novel_devices"])

    timeline = []
    for p in pairs:
        m = messages[p["msg_id"]]
        link = link_scores.get(p["msg_id"], {})
        reasons = ", ".join(link.get("top_reasons", [])[:3])
        timeline.append({
            "ts": m["received_at"],
            "source": "email",
            "ref": f"al-{m['id']}",
            "event": (f"Phishing email {m['id']} received; link {defang(link.get('url'))} "
                      f"scored {link.get('final_score', 0):.2f}" + (f" ({reasons})" if reasons else "")
                      + ("" if p["flagged"] else " — below threshold, joined on trail evidence")),
        })

    alert_by_event: dict[str, list[dict]] = {}
    for a in chain["alerts"]:
        alert_by_event.setdefault(a.get("evidence_ref"), []).append(a)

    seen_events = set()
    for ev in chain["events"]:
        seen_events.add(ev["event_id"])
        alerts = alert_by_event.get(ev["event_id"], [])
        reasons = "; ".join(r for a in alerts for r in a.get("reasons", [])[:2])
        timeline.append({
            "ts": ev["ts"],
            "source": "auth_log",
            "ref": ",".join(a["alert_id"] for a in alerts) or ev["event_id"],
            "event": event_phrase(ev) + (f" — {reasons}" if reasons else ""),
        })

    for ev in correlator.events_by_user.get(user, []):
        if ev["event_id"] in seen_events or ev["_ts"] <= first_msg["_ts"]:
            continue
        if (chain["end"] - ev["_ts"]).total_seconds() < -24 * 3600:
            break
        if ev.get("ip") in novel or ev.get("device_id") in novel:
            timeline.append({"ts": ev["ts"], "source": "auth_log", "ref": ev["event_id"],
                             "event": event_phrase(ev) + " — same attacker trail (no alert of its own)"})
    timeline.sort(key=lambda t: _ts_key(t["ts"]))

    confidence = round(min(0.99, max(p["score"] for p in pairs)), 2)
    post = bool(trail["post_compromise_alerts"])
    severity = "critical" if post and confidence >= cfg.high_confidence else "high" if post or confidence >= cfg.high_confidence else "medium"

    tags = ["T1566", "T1078"]
    for ev in chain["events"]:
        blob = f"{ev.get('action') or ''} {ev.get('detail') or ''}".lower()
        for word, tag in ACTION_TAGS:
            if word == "rule" and "forward" in blob:
                continue
            if word in blob and tag not in tags:
                tags.append(tag)
    for a in chain["alerts"]:
        if any("failure" in str(r).lower() for r in a.get("reasons", [])) and "T1110" not in tags:
            tags.append("T1110")

    explanation = _explain(user, pairs, messages, link_scores, chain, trail)
    actions = _actions(user, pairs, link_scores, chain, trail)

    return {
        "incident_id": inc_id,
        "user": user,
        "severity": severity,
        "confidence": confidence,
        "alerts": [f"al-{p['msg_id']}" for p in pairs] + [a["alert_id"] for a in chain["alerts"]],
        "timeline": timeline,
        "explanation": explanation,
        "recommended_actions": actions,
        "attack_tags": tags,
        "evidence": {
            "msg_ids": [p["msg_id"] for p in pairs],
            "chain_id": chain["chain_id"],
            "pairs": [{k: v for k, v in p.items() if k != "joined"} for p in pairs],
        },
    }


def _ts_key(ts):
    from .io import parse_ts
    return parse_ts(ts)


def _explain(user, pairs, messages, link_scores, chain, trail) -> str:
    u = short_user(user)
    p0 = pairs[0]
    m0 = messages[p0["msg_id"]]
    link = link_scores.get(p0["msg_id"], {})
    first_ev = chain["events"][0] if chain["events"] else None
    parts = [
        f"{u} received a suspicious email ({m0['id']}, {hhmm(m0['_ts'])}) whose link "
        f"{defang(link.get('url'))} scored {link.get('final_score', 0):.2f} for phishing risk."
    ]
    if len(pairs) > 1:
        extra = len(pairs) - 1
        parts.append(f"{extra} more suspicious email{'s' if extra > 1 else ''} reached the same user before the login: "
                     + ", ".join(p["msg_id"] for p in pairs[1:]) + ".")
    if first_ev:
        where = ", ".join(x for x in (first_ev.get("city"), first_ev.get("country")) if x)
        gap = (chain["start"] - m0["_ts"]).total_seconds() / 3600
        parts.append(f"{fmt_gap(gap)} later the account signed in from {where or 'an unusual location'}.")
    new_bits = []
    if trail["novel_devices"]:
        new_bits.append("device " + ", ".join(trail["novel_devices"]))
    if trail["novel_ips"]:
        new_bits.append("IP " + ", ".join(defang_ip(i) for i in trail["novel_ips"]))
    if trail["novel_countries"]:
        new_bits.append("country " + ", ".join(trail["novel_countries"]))
    if new_bits:
        parts.append(f"The {' and '.join(new_bits)} had never been seen for this user before the email arrived.")
    if trail["post_compromise_alerts"]:
        parts.append("The same trail then performed post-login actions (" +
                     ", ".join(trail["post_compromise_alerts"]) + "), which is typical after a stolen password.")
    if trail["shared_with_users"]:
        parts.append("The same infrastructure also triggered alerts for " +
                     ", ".join(short_user(x) for x in trail["shared_with_users"]) + ".")
    if not p0["flagged"]:
        parts.append("The link score alone was below the alert threshold; the join rests on the login trail.")
    parts.append("These alerts are linked by identity, timing and a shared attacker trail, so they are shown as one "
                 "incident. This is a risk assessment for analyst review, not proof of compromise.")
    return " ".join(parts)


def _actions(user, pairs, link_scores, chain, trail) -> list[str]:
    u = short_user(user)
    acts = [f"Reset the password for {u} and require MFA re-enrolment",
            f"Revoke all active sessions and refresh tokens for {u}"]
    hosts = []
    for p in pairs:
        url = link_scores.get(p["msg_id"], {}).get("url")
        if url:
            hosts.append(defang(url))
    if hosts:
        acts.append("Block the phishing destination(s) at the proxy and mail gateway: " + ", ".join(sorted(set(hosts))))
    if trail["novel_ips"]:
        acts.append("Block or watch-list IP " + ", ".join(defang_ip(i) for i in trail["novel_ips"]))
    if trail["novel_devices"]:
        acts.append("Remove device " + ", ".join(trail["novel_devices"]) + " from the account's trusted devices")
    blob = " ".join(f"{e.get('action') or ''} {e.get('detail') or ''}" for e in chain["events"]).lower()
    if "forward" in blob or "rule" in blob:
        acts.append("Delete the mailbox forwarding/inbox rule and review mail sent to the external address")
    if "download" in blob or "export" in blob:
        acts.append("Review what files were downloaded and assess data exposure")
    acts.append("Search other mailboxes for the same sender/QR campaign and notify the user")
    return acts
