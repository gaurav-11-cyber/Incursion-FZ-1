"""Login-anomaly detectors.

Plain-English summary
---------------------
We read every user's events in time order and keep a small memory per user:
devices seen, countries seen (with last date), recent sign-in hours, the last
successful sign-in place, recent failures and the largest normal download.

For each event, six rules can fire. Each "hit" has a detector name, a score
between 0 and 1 and one plain-English reason:

  impossible_travel  distance / time since the last sign-in > 900 km/h
  new_country        country not seen for this user in the previous 30 days
  odd_hours          sign-in hour outside the user's own usual window by > 2 h
  new_device         device id never seen for this user
  failure_burst      >= 5 failures within 15 min, then a success
  post_compromise    forwarding rule to an outside domain, or a very large download

A seventh, fuzzy detector (IsolationForest) looks at a combination of numbers
per sign-in and flags the rarest 1 %.

Hits on the same event are merged into ONE Alert (kind="login_anomaly"), so
one bad sign-in never shows up as three alerts. Its score is a "noisy OR":
1 - (1-s1)(1-s2)..., and its reasons list keeps every rule's sentence.

Nothing here reads the ground truth or the simulator's settings: the usual
hours, devices and countries are learned from the events themselves.
All thresholds were fixed before looking at results (see THRESHOLDS).
"""
from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import numpy as np

from src.common.geo import haversine_km
from src.common.schemas import Alert, LogEvent

THRESHOLDS = {
    "warmup_days": 7,              # history needed before history-based rules speak
    "travel_kmh": 900.0,           # faster than a passenger jet
    "travel_min_km": 500.0,        # ignore small location jumps
    "country_lookback_days": 30,
    "odd_hours_margin_h": 2.0,
    # Changed once after inspecting dev seed 2027 (was 15 and (5, 95)): a
    # percentile window from ~15 sign-ins was too narrow. Headline metrics come
    # from held-out seeds that were never inspected (see evaluate.py).
    "odd_hours_min_history": 25,   # sign-ins needed to learn a usual window
    "odd_hours_percentiles": (2, 98),
    "burst_failures": 5,
    "burst_window_min": 15,
    "bulk_download_files": 200,
    "bulk_download_vs_max": 3.0,   # or 3x the user's own previous largest
    "usual_city_min_logins": 5,    # a city counts as "usual" after 5 sign-ins
    "iforest_contamination": 0.01,
    "iforest_trees": 200,
}

BASE_SCORE = {
    "impossible_travel": 0.90,
    "failure_burst": 0.80,
    "post_compromise": 0.85,
    "new_country": 0.70,
    "new_device": 0.55,
    "odd_hours": 0.50,
}

DETECTORS = ["impossible_travel", "new_country", "odd_hours", "new_device",
             "failure_burst", "post_compromise", "isolation_forest"]


@dataclass
class Hit:
    event_id: str
    detector: str
    score: float
    reason: str


def _dt(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def _hour(dt: datetime) -> float:
    return dt.hour + dt.minute / 60 + dt.second / 3600


def _hhmm(h: float) -> str:
    h = h % 24
    return f"{int(h):02d}:{int(round((h - int(h)) * 60)) % 60:02d}"


def _fmt_gap(minutes: float) -> str:
    if minutes < 90:
        return f"{minutes:.0f} minutes"
    return f"{minutes / 60:.1f} hours"


def defang_email(addr: str) -> str:
    return addr.replace(".", "[.]") if "@" not in addr else \
        addr.split("@")[0] + "@" + addr.split("@")[1].replace(".", "[.]")


def _detail_value(detail: str, key: str) -> str:
    for part in detail.split(";"):
        k, _, v = part.partition("=")
        if k.strip() == key:
            return v.strip()
    return ""


@dataclass
class _UserState:
    first_ts: datetime | None = None
    devices: set = field(default_factory=set)
    device_counts: Counter = field(default_factory=Counter)
    country_last: dict = field(default_factory=dict)
    city_counts: Counter = field(default_factory=Counter)
    city_coords: dict = field(default_factory=dict)
    hours: deque = field(default_factory=deque)          # (dt, hour)
    last_success: LogEvent | None = None
    failures: deque = field(default_factory=deque)       # dt of recent failures
    max_download: int = 0


def _usual_city(st: _UserState) -> str | None:
    return st.city_counts.most_common(1)[0][0] if st.city_counts else None


class RuleDetectors:
    """Streams events in time order and returns hits plus per-login features
    (the features feed the IsolationForest)."""

    def __init__(self, thresholds: dict | None = None) -> None:
        self.t = {**THRESHOLDS, **(thresholds or {})}
        self.state: dict[str, _UserState] = {}
        self.hits: list[Hit] = []
        self.features: list[tuple[str, list[float]]] = []   # (event_id, vector)

    def _hit(self, ev_id: str, det: str, reason: str, score: float | None = None) -> None:
        self.hits.append(Hit(ev_id, det, round(score if score is not None else BASE_SCORE[det], 3), reason))

    def run(self, events: list[LogEvent]) -> list[Hit]:
        for ev in sorted(events, key=lambda e: (e.ts, e.event_id)):
            self._step(ev)
        return self.hits

    def _step(self, ev: LogEvent) -> None:
        t = self.t
        st = self.state.setdefault(ev.user, _UserState())
        now = _dt(ev.ts)
        if st.first_ts is None:
            st.first_ts = now
        warm = now >= st.first_ts + timedelta(days=t["warmup_days"])
        user_domain = ev.user.split("@")[-1].lower()

        # ---- post-compromise actions -------------------------------------
        if ev.action == "mail_forward_rule":
            to = _detail_value(ev.detail, "to")
            dom = to.split("@")[-1].lower() if "@" in to else ""
            if dom and dom != user_domain:
                self._hit(ev.event_id, "post_compromise",
                          f"Mailbox forwarding rule created to an outside address "
                          f"({defang_email(to)}) from {ev.city}, {ev.country}")
            return
        if ev.action == "file_download":
            try:
                n = int(_detail_value(ev.detail, "files") or 0)
            except ValueError:
                n = 0
            big = n >= t["bulk_download_files"] or (
                st.max_download > 0 and n >= t["bulk_download_vs_max"] * st.max_download and n >= 100)
            if big and warm:
                prev = f"previous largest {st.max_download}" if st.max_download else "no earlier downloads"
                self._hit(ev.event_id, "post_compromise",
                          f"Bulk download: {n} files in one action ({prev})")
            st.max_download = max(st.max_download, n)
            return
        if ev.action != "login":
            return

        # ---- failed sign-ins ------------------------------------------------
        if ev.result != "success":
            st.failures.append(now)
            return

        # ---- successful sign-in ---------------------------------------------
        win = timedelta(minutes=t["burst_window_min"])
        while st.failures and st.failures[0] < now - win:
            st.failures.popleft()
        n_fail = len(st.failures)
        if n_fail >= t["burst_failures"]:
            span = (now - st.failures[0]).total_seconds() / 60
            score = min(0.95, BASE_SCORE["failure_burst"] + 0.02 * (n_fail - t["burst_failures"]))
            self._hit(ev.event_id, "failure_burst",
                      f"{n_fail} failed sign-ins in {span:.0f} minutes, then a success", score)
        st.failures.clear()

        new_dev = ev.device_id not in st.devices
        if new_dev and warm:
            self._hit(ev.event_id, "new_device",
                      f"Unrecognised device {ev.device_id} (first time seen for this user)")

        cutoff = now - timedelta(days=t["country_lookback_days"])
        seen_recent = {c for c, last in st.country_last.items() if last >= cutoff}
        new_country = ev.country not in seen_recent
        if new_country and warm:
            usual = ", ".join(sorted(seen_recent)) or "none"
            self._hit(ev.event_id, "new_country",
                      f"First login from {ev.country} in {t['country_lookback_days']} days "
                      f"(seen recently: {usual})")

        # impossible travel against the previous successful sign-in
        speed = 0.0
        prev = st.last_success
        if prev is not None:
            dist = haversine_km(prev.lat, prev.lon, ev.lat, ev.lon)
            gap_min = max((now - _dt(prev.ts)).total_seconds() / 60, 1.0)
            speed = dist / (gap_min / 60)
            if dist >= t["travel_min_km"] and speed > t["travel_kmh"]:
                here_usual = st.city_counts[ev.city] >= t["usual_city_min_logins"]
                prev_usual = st.city_counts[prev.city] >= t["usual_city_min_logins"]
                reason = (f"{ev.city} login {_fmt_gap(gap_min)} after {prev.city} login "
                          f"({dist:,.0f} km, about {speed:,.0f} km/h)")
                # Blame the end of the pair that is away from the user's usual places,
                # so the real user's "return" sign-in at home is not the one flagged.
                target = prev.event_id if (here_usual and not prev_usual) else ev.event_id
                self._hit(target, "impossible_travel", reason)

        # odd hours against the user's own learned window
        h = _hour(now)
        while st.hours and st.hours[0][0] < cutoff:
            st.hours.popleft()
        hour_dev = 0.0
        if len(st.hours) >= t["odd_hours_min_history"]:
            hs = np.array([x[1] for x in st.hours])
            lo, hi = np.percentile(hs, t["odd_hours_percentiles"])
            med = float(np.median(hs))
            hour_dev = min(abs(h - med), 24 - abs(h - med))
            excess = max(lo - h, h - hi)
            if excess > t["odd_hours_margin_h"] and warm:
                score = min(0.8, BASE_SCORE["odd_hours"] + 0.05 * (excess - t["odd_hours_margin_h"]))
                self._hit(ev.event_id, "odd_hours",
                          f"{_hhmm(h)} login; usual window is {_hhmm(lo)} to {_hhmm(hi)}", score)

        # features for the fuzzy detector (only once history exists)
        if warm:
            home = _usual_city(st)
            km_home = 0.0
            if home is not None and home != ev.city:
                hlat, hlon = st.city_coords[home]
                km_home = haversine_km(hlat, hlon, ev.lat, ev.lon)
            self.features.append((ev.event_id, [
                hour_dev,
                math.log1p(km_home),
                math.log1p(st.device_counts[ev.device_id]),
                1.0 if new_country else 0.0,
                float(n_fail),
                math.log1p(speed),
                1.0 if now.weekday() >= 5 else 0.0,
            ]))

        # update memory
        st.devices.add(ev.device_id)
        st.device_counts[ev.device_id] += 1
        st.country_last[ev.country] = now
        st.city_counts[ev.city] += 1
        st.city_coords[ev.city] = (ev.lat, ev.lon)
        st.hours.append((now, h))
        st.last_success = ev


FEATURE_NAMES = ["hour far from usual", "far from usual city", "rarely used device",
                 "new country", "recent failures", "travel speed", "weekend"]


def isolation_forest_hits(features: list[tuple[str, list[float]]], seed: int = 2027,
                          thresholds: dict | None = None) -> list[Hit]:
    """Unsupervised: fit on every post-warm-up sign-in, flag the rarest 1 %.
    No labels are used, and contamination was fixed in advance."""
    from sklearn.ensemble import IsolationForest

    t = {**THRESHOLDS, **(thresholds or {})}
    if len(features) < 50:
        return []
    ids = [f[0] for f in features]
    X = np.array([f[1] for f in features], dtype=float)
    model = IsolationForest(n_estimators=t["iforest_trees"],
                            contamination=t["iforest_contamination"],
                            random_state=seed)
    model.fit(X)
    decision = model.decision_function(X)      # < 0 means outlier
    pred = model.predict(X)
    med = np.median(X, axis=0)
    mad = np.median(np.abs(X - med), axis=0)
    scale = np.where(mad > 0, mad * 1.4826, X.std(axis=0) + 1e-9)
    hits = []
    for i in np.where(pred == -1)[0]:
        z = np.abs(X[i] - med) / scale
        top = [FEATURE_NAMES[j] for j in np.argsort(-z)[:2] if z[j] > 1.0]
        extra = f" ({', '.join(top)})" if top else ""
        score = float(np.clip(0.4 + 3.0 * (-decision[i]), 0.4, 0.9))
        hits.append(Hit(ids[i], "isolation_forest", round(score, 3),
                        f"Unusual combination of time, place and device{extra}"))
    return hits


def hits_to_alerts(hits: list[Hit], events: list[LogEvent]) -> list[Alert]:
    """One Alert per suspicious event, reasons merged, noisy-OR score."""
    by_id = {e.event_id: e for e in events}
    grouped: dict[str, list[Hit]] = {}
    for h in hits:
        grouped.setdefault(h.event_id, []).append(h)
    rows = []
    for ev_id, hs in grouped.items():
        ev = by_id[ev_id]
        # keep one hit per detector (the strongest)
        best: dict[str, Hit] = {}
        for h in hs:
            if h.detector not in best or h.score > best[h.detector].score:
                best[h.detector] = h
        ordered = sorted(best.values(), key=lambda h: (-h.score, h.detector))
        p_clean = 1.0
        for h in ordered:
            p_clean *= 1.0 - h.score
        rows.append((ev.ts, ev_id, ev, round(min(0.99, 1.0 - p_clean), 3),
                     [h.reason for h in ordered]))
    rows.sort(key=lambda r: (r[0], r[1]))
    return [Alert(alert_id=f"al-log-{n:04d}", kind="login_anomaly", user=ev.user, ts=ts,
                  score=score, reasons=reasons, evidence_ref=ev_id)
            for n, (ts, ev_id, ev, score, reasons) in enumerate(rows, start=1)]


def detect(events: list[LogEvent], seed: int = 2027,
           thresholds: dict | None = None) -> tuple[list[Alert], list[Hit]]:
    rules = RuleDetectors(thresholds)
    hits = rules.run(events)
    hits = hits + isolation_forest_hits(rules.features, seed, thresholds)
    return hits_to_alerts(hits, events), hits
