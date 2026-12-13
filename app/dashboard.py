"""FZ-1 Quishing-to-Incident dashboard.   Run:  make app   (streamlit run app/dashboard.py)

Everything is offline. No URL is ever opened; links and IPs are shown defanged.
Risk scores are for analyst review, not proof of an attack.
"""
from __future__ import annotations

import html
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src.evaluate import demo, explain
from src.feedback import cache as fb_cache
from src.feedback import settings as fb_settings
from src.feedback import store as fb_store
from src.evaluate.context import build_context
from src.evaluate.safe import defang_text as safe

PAGES = ["Inbox & ingest", "Email analysis", "Logs view", "Incident view", "Analyst feedback", "Metrics",
         "Demo replay"]
DISCLAIMER = ("Risk scores are for analyst review, not proof of an attack or of anyone's guilt. "
              "Everything here runs offline on fixtures and simulated logs; no link is ever opened.")


@st.cache_resource(show_spinner="Loading models, fixtures and logs ...")
def get_ctx():
    return build_context()


@st.cache_resource(show_spinner="Reading Hindi and Marathi samples ...")
def get_multilingual(_ctx):
    return demo.multilingual_records(_ctx)


@st.cache_resource(show_spinner=False)
def get_feedback_cache():
    """The numeric feature cache (None if it has not been built yet)."""
    try:
        return fb_cache.load()
    except FileNotFoundError:
        return None


def feedback_buttons(f, e: dict, idx: int):
    """Confirm / Reject for one scored link. Stored in a local file; nothing is retrained until the feedback page."""
    link = next((l for l in f.links if l.defanged == e["link"] and (l.payload_type or "url") == "url"), None)
    if link is None:
        return
    rows = fb_store.load()
    current = fb_store.verdict_for(rows, fb_store.target_of(link))
    st.markdown("**Analyst feedback** (saved locally; retrain on the 'Analyst feedback' page)")
    c1, c2, c3 = st.columns(3)
    cache = get_feedback_cache()
    groups = fb_cache.test_group_set(cache) if cache is not None else None
    for col, verdict, label in ((c1, "phish", "Confirm: this is phishing"), (c2, "safe", "Reject: this is safe")):
        if col.button(label, key=f"fb_{f.msg_id}_{idx}_{verdict}"):
            try:
                fb_store.add(link, verdict, test_groups=groups)
                current = verdict
            except ValueError as exc:
                st.warning(str(exc))
    c3.caption("Your label so far: " + {"phish": "phishing", "safe": "safe", None: "none"}[current])


def badge(text: str, color: str) -> str:
    return (f"<span style='background:{html.escape(color)};color:#fff;padding:3px 10px;border-radius:12px;"
            f"font-size:0.85rem;font-weight:600'>{html.escape(str(text))}</span>")


def fmt(x, nd: int = 4) -> str:
    return "n/a" if x is None else f"{float(x):.{nd}f}"


def render_link_explanation(e: dict):
    """The 'why was this flagged' card for one link."""
    st.markdown(badge("FLAGGED" if e["flagged"] else "not flagged", "#b42318" if e["flagged"] else "#2f855a")
                + f"&nbsp;&nbsp;final score {e['final_score']:.2f} vs threshold {e['threshold']:.2f}", unsafe_allow_html=True)
    if e.get("scored_destination"):
        st.write("Scored destination (from the local mock table): " + safe(e["scored_destination"]))
    st.markdown("**How the score was built**")
    st.dataframe(pd.DataFrame(e["steps"]).rename(columns={"step": "step", "value": "value", "note": "what it means"}))
    st.markdown("**Top reasons (plain English)**")
    for r in e["reasons"]:
        st.markdown(f"- {safe(r)}")
    if e["wording_words"]:
        st.markdown(f"**Words that raised the wording score** ({e['wording_model']}): " + ", ".join(safe(w) for w in e["wording_words"]))
    fam = e["families"]
    st.markdown("**What-if: which parts of the link drive the link-model score?**")
    if fam["reliable"]:
        st.caption(f"Each family is reset to a typical safe link (which scores {fam['typical_link_score']:.2f}). "
                   f"'Score if removed' shows how far the score {fam['full_model_score']:.2f} falls; "
                   "'score on its own' shows what that family alone reaches. Families that overlap can each show a "
                   "small drop while still being strong on their own.")
        table = pd.DataFrame(fam["rows"]).rename(columns={
            "family": "feature family", "score_if_removed": "score if removed", "drop_if_removed": "drop",
            "score_on_its_own": "score on its own", "stands_out": "what stands out"})
        st.dataframe(table)
        fig = go.Figure(go.Bar(x=table["score on its own"], y=table["feature family"], orientation="h",
                               marker_color="#d92d20"))
        fig.update_layout(margin=dict(l=0, r=0, t=10, b=0), xaxis_title="link-model score if only this family is present",
                          yaxis=dict(autorange="reversed"), height=300)
        st.plotly_chart(fig)
    else:
        st.info("The what-if comparison is hidden: a typical safe link scores "
                f"{fam['typical_link_score']:.2f} with this model, so the comparison would mislead. Use the reasons above.")
    st.caption(e["caveat"])


# ---------------------------------------------------------------- page 1
def page_inbox(ctx):
    st.subheader("Inbox & ingest")
    st.caption("The 12 prepared fixtures. QR codes are decoded from the image bytes; nothing is fetched.")
    df = pd.DataFrame(demo.inbox_rows(ctx))
    c1, c2, c3 = st.columns(3)
    c1.metric("Messages", len(df))
    c2.metric("With a QR code", int((df["QR found"] == "yes").sum()))
    c3.metric("Links decoded or found", int(df["links"].sum()))
    st.dataframe(df)


# ---------------------------------------------------------------- page 2
def page_email(ctx):
    st.subheader("Email analysis")
    records = dict(ctx.by_id)
    extra = {f.msg_id: f for f in get_multilingual(ctx)}
    records.update(extra)
    mid = st.selectbox("Message", list(records), index=0)
    f = records[mid]
    if mid in extra:
        st.info("Hindi / Marathi bonus sample (synthetic). It is not counted in the 12-fixture metrics.")
    m = f.parsed.message
    st.markdown(f"**{safe(m.subject)}**  \nfrom {safe(m.sender)} to {safe(m.recipient)}  \n{m.received_at}")
    st.text(m.body_text)
    st.caption(f"Fixture label (evaluation only, never a model input): {f.label}")

    left, right = st.columns(2)
    with left:
        st.markdown("##### QR image (from the fixture file)")
        imgs = demo.image_blobs(f)
        if imgs:
            for name, data in imgs:
                st.image(data, caption=name, width=240)
        else:
            st.write("No image attachment.")
    with right:
        st.markdown("##### Decoded links (defanged)")
        rows = demo.link_rows(f)
        if rows:
            st.dataframe(pd.DataFrame(rows))
        else:
            st.write("No link found.")
        if any(l.is_shortener for l in f.links):
            st.info("Uses a URL shortener. It is resolved only through the local mock lookup table "
                    "(no network), and 'uses a shortener' is itself a risk feature.")

    st.markdown("##### Score vs threshold")
    srows = demo.score_rows(ctx, f)
    if srows:
        st.dataframe(pd.DataFrame(srows))
        top = max(f.scores, key=lambda s: s.final_score)
        st.progress(min(1.0, max(0.0, float(top.final_score))))
        st.markdown("**Top reasons:** " + "; ".join(safe(r) for r in top.top_reasons))
    else:
        st.write("No web link to score (for example a UPI, phone or WiFi QR payload).")

    st.markdown("##### Why was this flagged?")
    explanations = explain.explain_message(ctx, f)
    if not explanations:
        st.write("No web link to score, so there is nothing to explain.")
    for i, e in enumerate(explanations):
        with st.expander(f"{e['link']}  |  score {e['final_score']:.2f}  |  "
                         f"{'FLAGGED' if e['flagged'] else 'not flagged'}", expanded=len(explanations) == 1):
            render_link_explanation(e)
            feedback_buttons(f, e, i)

    st.markdown("##### Silo scanner vs our pipeline")
    a, b = st.columns(2)
    sv, ov = demo.silo_verdict(ctx, f), demo.our_verdict(ctx, f)
    with a:
        st.markdown("**Silo scanner** (plain-text links only)")
        st.markdown(badge("FLAGGED" if sv["flagged"] else "CLEAN", "#b42318" if sv["flagged"] else "#2f855a"),
                    unsafe_allow_html=True)
        st.write(sv["text"])
    with b:
        st.markdown("**Our pipeline** (QR decode + classifier + correlation)")
        st.markdown(badge("FLAGGED" if ov["flagged"] else "not flagged",
                          "#b42318" if ov["flagged"] else "#2f855a"), unsafe_allow_html=True)
        st.write(ov["text"])
    if not ov["incidents"] and f.msg_id in ctx.messages:
        st.markdown("##### Why was it not joined into an incident?")
        for line in explain.why_not_joined(ctx, f.msg_id):
            st.write(line)
    elif ov["incidents"]:
        st.caption("This message is part of an incident. See 'Incident view' for why the alerts were joined.")
    st.caption("Risk score for analyst review, not proof.")


# ---------------------------------------------------------------- page 3
def page_logs(ctx):
    st.subheader("Logs view (simulated authentication logs)")
    users = demo.users_with_alerts(ctx)
    default = users.index("user042@corp.test") if "user042@corp.test" in users else 0
    user = st.selectbox("User (users with incidents first)", users, index=default)
    rows = demo.user_event_rows(ctx, user)
    if not rows:
        st.write("No events for this user.")
        return
    df = pd.DataFrame(rows)
    df["time"] = pd.to_datetime(df["ts"], utc=True, errors="coerce")
    c1, c2, c3 = st.columns(3)
    c1.metric("Events", len(df))
    c2.metric("Anomaly alerts", int((df["status"] != "normal login").sum()))
    c3.metric("Countries", int(df["country"].nunique()))

    fig = px.scatter_geo(df, lat="lat", lon="lon", color="status", hover_name="city",
                         hover_data=["time", "action", "ip (defanged)", "device", "reasons"],
                         color_discrete_map=demo.STATUS_COLORS)
    fig.update_traces(marker=dict(size=11, opacity=0.85))
    fig.update_layout(margin=dict(l=0, r=0, t=10, b=0), legend_title_text="")
    st.plotly_chart(fig)

    fig2 = px.scatter(df, x="time", y="city", color="status", symbol="action",
                      hover_data=["event", "ip (defanged)", "device", "reasons"],
                      color_discrete_map=demo.STATUS_COLORS)
    fig2.update_traces(marker=dict(size=11))
    fig2.update_layout(margin=dict(l=0, r=0, t=10, b=0), legend_title_text="")
    st.plotly_chart(fig2)

    flagged = df[df["status"] != "normal login"]
    st.markdown("##### Anomalies and why they fired")
    if len(flagged):
        st.dataframe(flagged[["ts", "alert", "status", "action", "city", "country", "ip (defanged)",
                              "device", "detail", "reasons"]])
    else:
        st.write("No anomaly alerts for this user.")
    with st.expander("All events for this user"):
        st.dataframe(df.drop(columns=["time"]))


# ---------------------------------------------------------------- page 4
def page_incident(ctx):
    st.subheader("Incident view")
    incs = ctx.result.get("incidents", [])
    if not incs:
        st.write("No incidents were formed.")
        return
    opts = demo.incident_options(ctx)
    choice = st.selectbox("Incident", opts, index=0)
    inc = incs[opts.index(choice)]
    sev = str(inc.get("severity", "")).lower()
    st.markdown(badge(sev.upper(), demo.SEVERITY_COLORS.get(sev, "#4a5568")) + "&nbsp;&nbsp;"
                + badge(f"confidence {fmt(inc.get('confidence'), 2)}", "#2b6cb0") + "&nbsp;&nbsp;"
                + badge(f"{len(inc.get('alerts', []))} alerts -> 1 incident", "#4a5568"), unsafe_allow_html=True)
    st.markdown(f"**User:** {safe(inc.get('user'))}")

    st.markdown("##### One timeline (email + auth log)")
    st.dataframe(pd.DataFrame(demo.timeline_rows(inc)))
    st.markdown("##### Explanation")
    st.write(safe(inc.get("explanation", "")))
    a, b = st.columns(2)
    with a:
        st.markdown("##### Recommended actions")
        for act in inc.get("recommended_actions", []):
            st.markdown(f"- {safe(act)}")
    with b:
        st.markdown("##### ATT&CK tags")
        st.write(", ".join(inc.get("attack_tags", [])) or "-")
        st.markdown("##### Alerts joined")
        st.write(", ".join(str(x) for x in inc.get("alerts", [])))

    st.markdown("##### Why were these alerts joined? (in plain English)")
    story = explain.join_story(inc, ctx.cfg)
    st.write(story["intro"])
    for ps in story["pairs"]:
        with st.expander(f"Email {ps['msg_id']}: pair score {ps['recomputed_score']:.2f}", expanded=True):
            for line in ps["lines"]:
                st.markdown(f"- {line}")
    st.caption(story["closing"])

    st.markdown("##### Why was this joined? (score breakdown)")
    ev = demo.evidence_view(inc)
    if not (ev["scalars"] or ev["pairs"] or ev["other"]):
        st.write("No evidence block stored for this incident.")
        return
    if ev["scalars"]:
        st.json(ev["scalars"])
    if ev["components"]:
        comp = pd.DataFrame(ev["components"])
        fig = go.Figure()
        for col, color in (("link", "#d92d20"), ("time", "#f59f00"), ("trail", "#2b6cb0")):
            fig.add_trace(go.Bar(name=col, x=comp["pair"], y=comp[col], marker_color=color))
        fig.update_layout(barmode="group", margin=dict(l=0, r=0, t=10, b=0), yaxis_title="score (0-1)",
                          xaxis_title="email / login pair")
        st.plotly_chart(fig)
        st.caption("link = how risky the email's link looked; time = how soon the login followed; "
                   "trail = shared device / IP / domain evidence.")
    if ev["pairs"]:
        st.dataframe(pd.DataFrame(ev["pairs"]))
    for k, row in ev["other"].items():
        with st.expander(k):
            st.json(row)


# ---------------------------------------------------------------- feedback page
def _pct(x):
    return "n/a" if x is None else f"{x:.4f}"


def page_feedback(ctx):
    st.subheader("Analyst feedback: confirm or reject, retrain, compare")
    st.write("An analyst marks links as phishing or safe (buttons on 'Email analysis'). Retraining refits the link model on "
             "the original training split plus these labels, then compares before and after. The held-out test split is "
             "never trained on. The base models are never overwritten, and 'Reset' returns everything to the start.")
    if get_feedback_cache() is None:
        st.warning("The feature cache is missing, so retraining is switched off. Build it once with "
                   "`python -m src.feedback cache` (needs data/raw).")
    rows = fb_store.load()
    c1, c2, c3 = st.columns(3)
    if c1.button("Load prepared demo feedback"):
        rows = fb_store.load_demo()
        st.session_state.pop("fb_report", None)
    if c3.button("Reset feedback and refit model"):
        fb_store.reset()
        st.session_state.pop("fb_report", None)
        rows = []
        st.success("Feedback, refit model and saved comparison deleted. Base models are untouched.")
    st.markdown(f"**{len(rows)} feedback item(s)**")
    if rows:
        st.dataframe(pd.DataFrame([{"message": r["msg_id"], "link (defanged)": r["link_defanged"],
                                    "your label": "phishing" if r["verdict"] == "phish" else "safe"} for r in rows]))
    if c2.button("Retrain with feedback", disabled=not rows or get_feedback_cache() is None):
        from src.feedback.__main__ import run_retrain_and_compare
        with st.spinner("Refitting the link model and comparing ..."):
            st.session_state["fb_report"] = run_retrain_and_compare(ctx=ctx, rows=rows, cache=get_feedback_cache())
    rep = st.session_state.get("fb_report")
    if rep is None and fb_settings.REPORT_FILE.exists():
        import json as _json
        rep = _json.loads(fb_settings.REPORT_FILE.read_text())
    if not rep:
        st.info("No comparison yet. Load the demo feedback (or label links yourself), then press 'Retrain with feedback'.")
        return

    h, s_, fx = rep["heldout"], rep["stress"], rep["fixtures"]
    st.markdown(f"##### Held-out test split (n={h['n']}): never trained on")
    table = []
    for key, label in (("url_only", "link model"), ("final", "final score (link + wording)")):
        for when in ("before", "after"):
            m = h[when][key]
            table.append({"model": f"{label}, {when}", "precision": m["precision"], "recall": m["recall"],
                          "false-positive rate": m["false_positive_rate"],
                          "precision if 1% phishing": m["precision_if_1pct_phish"]})
    st.dataframe(pd.DataFrame(table))
    a, b = st.columns(2)
    a.metric("Safe-link stress set: false alarms", f"{s_['after']['false_alarms']} of {s_['n']}",
             delta=s_["after"]["false_alarms"] - s_["before"]["false_alarms"], delta_color="inverse")
    fair = fx["fair_subset"]
    b.metric("Fixtures without feedback: correct", _pct(fair["correct_after"]),
             delta=None if fair["correct_before"] is None else round(fair["correct_after"] - fair["correct_before"], 4))
    st.markdown("##### Fixture messages")
    st.dataframe(pd.DataFrame([{"message": r["msg_id"], "truth": "phishing" if r["truth"] else "safe",
                                "score before": r["score_before"], "score after": r["score_after"],
                                "flagged before": r["flagged_before"], "flagged after": r["flagged_after"],
                                "you labelled it": "yes (fitted on)" if r["received_feedback"] else "no"}
                               for r in fx["rows"]]))
    st.caption(fx["note"])
    for c in rep["caveats"]:
        st.caption(c)
    if rep.get("cache_check") and not rep["cache_check"]["matches"]:
        st.error("The feature cache does not match the saved training report; the 'before' numbers are not trustworthy.")


# ---------------------------------------------------------------- page 5
def _cm_fig(m: dict, title: str):
    c = m["confusion_matrix"]
    z = [[c["tn"], c["fp"]], [c["fn"], c["tp"]]]
    fig = go.Figure(data=go.Heatmap(z=z, x=["predicted benign", "predicted phishing"],
                                    y=["actual benign", "actual phishing"], text=z,
                                    texttemplate="%{text}", colorscale="Blues", showscale=False))
    fig.update_layout(title=title, margin=dict(l=0, r=0, t=40, b=0), height=280)
    fig.update_yaxes(autorange="reversed")
    return fig


def _metric_df(rows: list) -> pd.DataFrame:
    out = []
    for name, m in rows:
        if not m:
            continue
        c = m.get("confusion_matrix", {})
        out.append({"system": name, "n": m.get("n"), "precision": m.get("precision"), "recall": m.get("recall"),
                    "false-positive rate": m.get("false_positive_rate"), "TP": c.get("tp"), "FP": c.get("fp"),
                    "TN": c.get("tn"), "FN": c.get("fn")})
    return pd.DataFrame(out)


def page_metrics(ctx):
    st.subheader("Metrics")
    if st.button("Re-run evaluation now"):
        st.session_state["summary"] = demo.load_or_compute_summary(ctx, refresh=True, runs=5)
    if "summary" not in st.session_state:
        with st.spinner("Loading saved eval_summary.json, or computing it now ..."):
            st.session_state["summary"] = demo.load_or_compute_summary(ctx)
    s = st.session_state["summary"]
    h, cl = s["headline"], s["classification"]
    st.caption(f"Generated {s['meta']['created_utc']} (seed {s['meta']['seed']}). `make eval` regenerates this.")
    st.info("Headline set: " + h["evaluation_set"])
    c = st.columns(4)
    c[0].metric("Precision", fmt(h["precision"]))
    c[1].metric("Recall", fmt(h["recall"]))
    c[2].metric("False-positive rate", fmt(h["false_positive_rate"]))
    c[3].metric("Correlation accuracy", fmt(h["correlation_accuracy"]))
    d = st.columns(4)
    d[0].metric("Grouping accuracy", fmt(h["grouping_accuracy"]))
    d[1].metric("Latency median (ms)", h["latency_median_ms"])
    d[2].metric("Latency p95 (ms)", h["latency_p95_ms"])
    d[3].metric("Alert reduction", h["alert_reduction_in_incidents"])

    fx = cl["fixtures"]
    st.markdown("##### Baselines on the fixtures (silo scanner vs rule-only vs full pipeline)")
    b = fx["baselines"]
    st.dataframe(_metric_df([("1) silo scanner (no QR)", b["silo_scanner"]), ("2) rule-only scorer", b["rule_only"]),
                             ("full classifier", b["full_classifier"]), ("3) full pipeline", b["full_pipeline"])]))
    mq = fx["qr_phish_missed_by_silo"]
    st.success(f"Headline gap: the silo scanner missed {mq['count']} of {fx['qr_phish_total']} QR phishing "
               f"messages; the full pipeline caught {fx['qr_phish_caught_by_pipeline']['count']}.")
    rows = []
    for ch, sysm in fx["by_channel"].items():
        rows += [(f"[{ch}] silo scanner", sysm["silo_scanner"]), (f"[{ch}] full pipeline", sysm["full_pipeline"])]
    st.markdown("##### QR messages vs plain-link messages")
    st.dataframe(_metric_df(rows))

    ho, org = cl.get("heldout_url_split"), cl.get("organizers_test_set")
    pool = []
    if org and org.get("available"):
        pool.append(("Organizers' test set", org))
    if ho:
        pool += [("Held-out: final score", ho["final_score"]), ("Held-out: URL model only", ho["url_model_only"]),
                 ("Held-out: rule-only", ho["rule_baseline"])]
        st.markdown("##### Held-out URL test split")
        st.dataframe(_metric_df(pool))
    pool += [("Fixtures: full pipeline", b["full_pipeline"]), ("Fixtures: silo scanner", b["silo_scanner"])]
    pool = [(n, m) for n, m in pool if m]
    st.markdown("##### Confusion matrix")
    pick = st.selectbox("Show", [n for n, _ in pool])
    m = dict(pool)[pick]
    cb = m["class_balance"]
    st.plotly_chart(_cm_fig(m, f"{pick} (n={m['n']}, {fmt(cb['phish_share'], 2)} phishing share)"))
    st.caption(f"Class balance: {cb['phish']} phishing / {cb['benign']} benign. Accuracy alone misleads when "
               "most mail is safe, so read precision, recall and FPR together.")

    st.markdown("##### Correlation, alert reduction and latency")
    cr, ar, lt = s["correlation"], s["alert_reduction"], s["latency"]
    st.dataframe(pd.DataFrame([
        {"metric": "join accuracy", "value": cr.get("correlation_accuracy")},
        {"metric": "grouping accuracy", "value": cr.get("grouping_accuracy")},
        {"metric": "join precision", "value": cr.get("join_precision")},
        {"metric": "join recall", "value": cr.get("join_recall")},
        {"metric": "join false-positive rate", "value": cr.get("join_false_positive_rate")},
        {"metric": "alert reduction (inside incidents)", "value": ar["in_incidents"]["text"]},
        {"metric": "alert reduction (whole dataset)", "value": f"{ar['whole_dataset']['ratio']}x"},
        {"metric": "latency end-to-end median / p95 (ms)", "value": f"{lt['end_to_end']['median']} / {lt['end_to_end']['p95']}"},
    ]).astype(str))
    st.caption(lt["note"])
    with st.expander("Assumptions and limits"):
        for n in s["notes"]:
            st.markdown(f"- {safe(n)}")


# ---------------------------------------------------------------- page 6
def _render_stage(stg: dict):
    st.markdown(f"**{stg['title']}**")
    if stg.get("badge"):
        st.markdown(badge(*stg["badge"]), unsafe_allow_html=True)
    st.write(safe(stg.get("text", "")))
    if stg.get("rows"):
        st.dataframe(pd.DataFrame(stg["rows"]))
    st.divider()


def page_replay(ctx):
    st.subheader("Replay the prepared attack")
    st.write("Runs message msg-001 live through ingest, scoring and correlation, the same way every time.")
    c1, c2, c3 = st.columns(3)
    if c1.button("Replay prepared attack"):
        with st.spinner("Running msg-001 through the pipeline ..."):
            st.session_state["replay"] = demo.run_replay(ctx, "msg-001")
        st.session_state["replay_step"] = 1
    rp = st.session_state.get("replay")
    if not rp:
        st.info("Press 'Replay prepared attack' to start.")
        return
    n = len(rp["stages"])
    if c2.button("Next step"):
        st.session_state["replay_step"] = min(n, st.session_state.get("replay_step", 1) + 1)
    if c3.button("Show everything"):
        st.session_state["replay_step"] = n
    step = st.session_state.get("replay_step", 1)
    for stg in rp["stages"][:step]:
        _render_stage(stg)
    if step >= n:
        a, b, c = st.columns(3)
        a.metric("Separate alerts", rp["alerts_before"])
        b.metric("Incidents", rp["incidents_after"])
        c.metric("Pipeline time (ms)", rp["elapsed_ms"])
        st.caption("Consistent with the full 12-message run: "
                   + ("yes" if rp["matches_full_run"] else "no - check the full run") +
                   ". Risk score for analyst review, not proof.")
    else:
        st.caption(f"Step {step} of {n}")


PAGE_FUNCS = {"Inbox & ingest": page_inbox, "Email analysis": page_email, "Logs view": page_logs,
              "Incident view": page_incident, "Analyst feedback": page_feedback, "Metrics": page_metrics,
              "Demo replay": page_replay}


def main():
    st.set_page_config(page_title="FZ-1 Quishing-to-Incident", layout="wide")
    ctx = get_ctx()
    page = st.sidebar.radio("Page", PAGES)
    st.sidebar.caption("GDG DIT x Incursion 2027, Firewall Zero, FZ-1")
    st.sidebar.caption("Offline demo. No link is ever opened.")
    st.title("Quishing-to-Incident")
    st.caption(DISCLAIMER)
    PAGE_FUNCS[page](ctx)


if __name__ == "__main__":
    main()
