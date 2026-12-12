"""Data helpers for the dashboard (no Streamlit import, so they are unit-testable).

Every string that can hold a link, host or IP goes through defang_text before it is returned.
Nothing here opens a URL.
"""
from __future__ import annotations

import json
import time

from .context import (PLAIN_SOURCES, QR_SOURCES, REPORT_DIR, Context, FixtureRecord, best_score_dict,
                      incident_msg_ids)
from .safe import defang_text as safe

SEVERITY_COLORS = {"critical": "#b42318", "high": "#d9480f", "medium": "#b7791f", "low": "#2b6cb0",
                   "info": "#4a5568"}
STATUS_COLORS = {"normal login": "#9aa5b1", "anomaly alert": "#f59f00", "in an incident": "#d92d20"}


# ------------------------------------------------------------------ inbox / email analysis
def inbox_rows(ctx: Context) -> list:
    rows = []
    for f in ctx.fixtures:
        m = f.parsed.message
        qr = [l for l in f.links if l.source in QR_SOURCES]
        rows.append({
            "id": f.msg_id, "received": m.received_at, "from": safe(m.sender), "to": safe(m.recipient),
            "subject": m.subject, "links": len(f.links), "plain-text links": len(f.links) - len(qr),
            "QR found": "yes" if qr else "no",
            "QR payload": ", ".join(sorted({l.payload_type or "url" for l in qr})) or "-",
        })
    return rows


def link_rows(f) -> list:
    from src.classify.scoring import defang
    out = []
    for l in f.links:
        out.append({
            "source": l.source, "payload": l.payload_type or "url",
            "link (defanged)": l.defanged or safe(l.raw_value),
            "shortener": "yes" if l.is_shortener else "no", "resolved via": l.resolved_via,
            "resolved to (defanged)": defang(l.resolved_url) if l.resolved_url else "-",
        })
    return out


def score_rows(ctx: Context, f) -> list:
    return [{"link (defanged)": s.url, "url score": s.url_score,
             "text score": s.text_score, "final score": s.final_score,
             "threshold": round(ctx.threshold, 4),
             "verdict": "FLAGGED" if s.final_score >= ctx.threshold else "not flagged",
             "top reasons": "; ".join(s.top_reasons)} for s in f.scores]


def silo_verdict(ctx: Context, f) -> dict:
    n_plain = sum(1 for l in f.links if l.source in PLAIN_SOURCES)
    top = max((s.final_score for s in f.silo_scores), default=None)
    flagged = top is not None and top >= ctx.threshold
    if n_plain == 0:
        text = "CLEAN - it sees no plain-text or HTML link (QR images are invisible to it)"
    elif flagged:
        text = f"FLAGGED (score {top:.2f}) - found {n_plain} plain-text/HTML link(s)"
    else:
        text = f"CLEAN (score {top:.2f}) - found {n_plain} plain-text/HTML link(s), none risky enough"
    return {"flagged": flagged, "text": text, "n_plain_links": n_plain}


def our_verdict(ctx: Context, f) -> dict:
    top = max((s.final_score for s in f.scores), default=None)
    n_qr = sum(1 for l in f.links if l.source in QR_SOURCES)
    in_inc = [i["incident_id"] for i in ctx.result.get("incidents", []) if f.msg_id in incident_msg_ids(i)]
    if top is None:
        text = f"NO URL TO SCORE - decoded {n_qr} QR code(s) offline, payload is not a web link"
        flagged = False
    else:
        flagged = top >= ctx.threshold
        text = (f"FLAGGED (score {top:.2f} vs threshold {ctx.threshold:.2f})" if flagged
                else f"not flagged (score {top:.2f} vs threshold {ctx.threshold:.2f})")
        if n_qr:
            text += f" - decoded {n_qr} QR code(s) offline"
    if in_inc:
        text += f"; joined into {', '.join(in_inc)}"
    return {"flagged": flagged or bool(in_inc), "text": text, "incidents": in_inc}


def image_blobs(f) -> list:
    """(filename, bytes) for attachments that are images. PDFs are skipped. Bytes come from the fixture file."""
    out = []
    for name, data in getattr(f.parsed, "blobs", []) or []:
        if data[:4] == b"%PDF":
            continue
        out.append((name, data))
    return out


def multilingual_records(ctx: Context) -> list:
    """Hindi/Marathi bonus samples, shown in Email analysis. Not part of the 12-fixture metrics."""
    from src.classify.multilingual import FIXTURE_DIR
    from src.ingest import ingest_file
    from src.ingest.pipeline import message_files

    if not FIXTURE_DIR.is_dir():
        return []
    out = []
    for path in message_files(FIXTURE_DIR):
        parsed, links = ingest_file(path)
        plain = [l for l in links if l.source in PLAIN_SOURCES]
        label = parsed.message.label or "unknown"
        out.append(FixtureRecord(
            msg_id=parsed.message.id, path=str(path), parsed=parsed, links=list(links),
            scores=ctx.scorer.score_message(parsed, links),
            silo_scores=ctx.scorer.score_message(parsed, plain) if plain else [],
            rule_scores=[], label=label, label_source="fixture",
            truth=1 if label.startswith("phish") else 0,
            channel="qr" if any(l.source in QR_SOURCES for l in links) else "plain"))
    return out


# ------------------------------------------------------------------ logs
def login_alerts_for(ctx: Context, user: str) -> list:
    return [a for a in ctx.alerts if a.get("user") == user]


def user_event_rows(ctx: Context, user: str) -> list:
    alerts_by_ev = {a.get("evidence_ref"): a for a in ctx.alerts if a.get("user") == user}
    in_inc = set()
    for inc in ctx.result.get("incidents", []):
        if inc.get("user") == user:
            in_inc |= {str(a) for a in inc.get("alerts", [])}
    rows = []
    for e in ctx.events:
        if e.get("user") != user:
            continue
        a = alerts_by_ev.get(e.get("event_id"))
        status = "normal login"
        if a:
            status = "in an incident" if a.get("alert_id") in in_inc else "anomaly alert"
        rows.append({
            "ts": e.get("ts"), "event": e.get("event_id"), "action": e.get("action", "login"),
            "result": e.get("result"), "city": e.get("city"), "country": e.get("country"),
            "lat": e.get("lat"), "lon": e.get("lon"), "ip (defanged)": safe(e.get("ip")),
            "device": e.get("device_id"), "detail": safe(e.get("detail", "")),
            "status": status,
            "reasons": safe("; ".join(a.get("reasons", []))) if a else "",
            "alert": a.get("alert_id") if a else "",
        })
    rows.sort(key=lambda r: str(r["ts"]))
    return rows


def users_with_alerts(ctx: Context) -> list:
    counts = {}
    for a in ctx.alerts:
        counts[a.get("user")] = counts.get(a.get("user"), 0) + 1
    incident_users = {i.get("user") for i in ctx.result.get("incidents", [])}
    return sorted(counts, key=lambda u: (u not in incident_users, -counts[u], str(u)))


# ------------------------------------------------------------------ incidents
def incident_options(ctx: Context) -> list:
    return [f"{i['incident_id']}  |  {i.get('user')}  |  {i.get('severity')}" for i in ctx.result.get("incidents", [])]


def flatten(d, prefix="") -> dict:
    out = {}
    if isinstance(d, dict):
        for k, v in d.items():
            out.update(flatten(v, f"{prefix}{k}." if isinstance(v, dict) else f"{prefix}{k}"))
        return out
    if isinstance(d, (list, tuple, set)):
        out[prefix.rstrip(".")] = ", ".join(safe(x) for x in d)
        return out
    out[prefix.rstrip(".")] = safe(d) if isinstance(d, str) else d
    return out


def _flatten_into(d, prefix, out):
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            _flatten_into(v, key + ".", out)
        elif isinstance(v, (list, tuple, set)):
            out[key] = ", ".join(safe(x) for x in v)
        else:
            out[key] = safe(v) if isinstance(v, str) else v


def evidence_view(inc: dict) -> dict:
    """Generic, defensive view of the `evidence` block: scalars, per-pair rows and score components."""
    ev = inc.get("evidence") or {}
    scalars, pair_rows, others = {}, [], {}
    for k, v in ev.items():
        if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
            for x in v:
                row = {}
                _flatten_into(x, "", row)
                pair_rows.append(row)
        elif isinstance(v, (str, int, float, bool)) or v is None:
            scalars[k] = safe(v) if isinstance(v, str) else v
        elif isinstance(v, list):
            scalars[k] = ", ".join(safe(x) for x in v)
        elif isinstance(v, dict):
            row = {}
            _flatten_into(v, "", row)
            others[k] = row
    comps = []
    for r in pair_rows:
        link, tm = r.get("link_score"), r.get("time_score")
        trail = r.get("trail.score", r.get("trail_score"))
        if any(isinstance(x, (int, float)) for x in (link, tm, trail)):
            comps.append({"pair": str(r.get("msg_id") or r.get("path") or len(comps) + 1),
                          "link": link or 0, "time": tm or 0, "trail": trail or 0})
    return {"scalars": scalars, "pairs": pair_rows, "components": comps, "other": others}


def timeline_rows(inc: dict) -> list:
    return [{"time": t.get("ts"), "source": t.get("source"), "ref": t.get("ref"), "what happened": safe(t.get("event"))}
            for t in inc.get("timeline", [])]


# ------------------------------------------------------------------ metrics page
def load_or_compute_summary(ctx: Context, refresh: bool = False, runs: int = 5) -> dict:
    p = REPORT_DIR / "eval_summary.json"
    if p.exists() and not refresh:
        try:
            return json.loads(p.read_text())
        except Exception:
            pass
    from .core import run_eval
    return run_eval(runs=runs, ctx=ctx)


# ------------------------------------------------------------------ the replay
def run_replay(ctx: Context, msg_id: str = "msg-001") -> dict:
    """Run one message live through ingest -> score -> correlate and describe each step."""
    from src.correlate import Correlator
    from src.ingest import ingest_file

    t0 = time.perf_counter()
    msg_row = ctx.messages[msg_id]
    parsed, links = ingest_file(msg_row["path"])
    m = parsed.message
    silo_links = [l for l in links if l.source in PLAIN_SOURCES]
    silo = ctx.scorer.score_message(parsed, silo_links) if silo_links else []
    ls = ctx.scorer.score_message(parsed, links)
    sc = best_score_dict(ls, ctx.threshold)
    # The live message is correlated together with the same user's other prepared messages (their stored
    # scores), so the replay reproduces exactly what the full run builds for this user.
    same_user = {k: v for k, v in ctx.messages.items() if v.get("recipient") == msg_row.get("recipient")}
    same_user[msg_id] = msg_row
    scores = {k: v for k, v in ctx.link_scores.items() if k in same_user and k != msg_id}
    if sc:
        scores[msg_id] = sc
    result = Correlator(ctx.events, ctx.alerts, ctx.cfg).correlate(same_user, scores)
    elapsed = (time.perf_counter() - t0) * 1000
    inc = next((i for i in result.get("incidents", []) if msg_id in incident_msg_ids(i)), None)

    alerts_by_id = {a.get("alert_id"): a for a in ctx.alerts}
    events_by_id = {e.get("event_id"): e for e in ctx.events}
    login_ids = [a for a in (inc or {}).get("alerts", []) if str(a).startswith("al-log-")]
    login_rows = []
    for aid in login_ids:
        a = alerts_by_id.get(aid, {})
        e = events_by_id.get(a.get("evidence_ref"), {})
        login_rows.append({"alert": aid, "time": a.get("ts"), "score": a.get("score"),
                           "where": f"{e.get('city', '?')}, {e.get('country', '?')}",
                           "ip (defanged)": safe(e.get("ip", "")), "action": e.get("action", "login"),
                           "why": safe("; ".join(a.get("reasons", [])))})

    full_inc = next((i for i in ctx.result.get("incidents", []) if msg_id in incident_msg_ids(i)), None)
    matches = bool(inc and full_inc and set(inc.get("alerts", [])) <= set(full_inc.get("alerts", [])))
    top = ls[0] if ls else None
    n_before = len((inc or {}).get("alerts", [])) or (1 if sc and sc["flagged"] else 0)

    stages = [
        {"title": "1. The email arrives",
         "text": "A message with a QR code lands in the inbox. Nothing has been opened.",
         "rows": [{"field": "From", "value": safe(m.sender)}, {"field": "To", "value": safe(m.recipient)},
                  {"field": "Received", "value": m.received_at}, {"field": "Subject", "value": m.subject}]},
        {"title": "2. A silo scanner reads only plain-text links",
         "text": silo_text(silo_links, silo, ctx.threshold),
         "badge": ("CLEAN" if not any(s.final_score >= ctx.threshold for s in silo) else "FLAGGED",
                   "#2f855a" if not any(s.final_score >= ctx.threshold for s in silo) else "#b42318")},
        {"title": "3. We decode the QR code offline",
         "text": "The image is decoded from its bytes. The destination is never visited.",
         "rows": [{"source": l.source, "payload": l.payload_type or "url", "link (defanged)": l.defanged,
                   "shortener": "yes" if l.is_shortener else "no"} for l in links]},
        {"title": "4. We score the decoded link",
         "text": (f"final score {top.final_score:.2f} vs threshold {ctx.threshold:.2f} "
                  f"({'flagged' if top.final_score >= ctx.threshold else 'not flagged'}). "
                  f"Reasons: {'; '.join(top.top_reasons)}") if top else "No URL payload to score.",
         "badge": (("FLAGGED", "#b42318") if sc and sc["flagged"] else ("not flagged", "#2f855a"))},
        {"title": "5. The login monitor raises its own, separate alerts",
         "text": (f"{len(login_rows)} login-side alert(s) for {safe(m.recipient)} after the email."
                  if login_rows else "No login alert is linked to this message."),
         "rows": login_rows},
        {"title": "6. The correlation engine joins them",
         "text": (f"{n_before} separate alerts (emails and logins) become 1 incident: {inc['incident_id']} "
                  f"({inc.get('severity')}, confidence {inc.get('confidence')})." if inc
                  else "No incident formed; the email alert stays a separate, lower-severity alert."),
         "rows": timeline_rows(inc) if inc else [],
         "badge": ((str(inc.get("severity", "")).upper(), SEVERITY_COLORS.get(inc.get("severity"), "#4a5568"))
                   if inc else None)},
    ]
    return {"msg_id": msg_id, "user": m.recipient, "stages": stages, "alerts_before": n_before,
            "incidents_after": 1 if inc else 0, "incident": inc, "elapsed_ms": round(elapsed, 1),
            "matches_full_run": matches}


def silo_text(silo_links, silo_scores, threshold) -> str:
    if not silo_links:
        return "It finds no plain-text or HTML link in the message, so it calls the email CLEAN. It cannot see the QR image."
    top = max((s.final_score for s in silo_scores), default=0.0)
    return f"It reads {len(silo_links)} plain-text/HTML link(s); best score {top:.2f} vs threshold {threshold:.2f}."
