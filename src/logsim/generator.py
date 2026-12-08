"""Seeded authentication-log simulator.

Plain-English summary
---------------------
1. Make ~100 users. Each gets a home city, a working window (e.g. 09:00-18:30),
   a laptop and sometimes a phone, and an office IP from a private range.
2. Walk through 30 days. On weekdays each user signs in 2-5 times inside the
   window; on weekends rarely. Small noise: password typos, a late sign-in,
   a business trip, a replaced laptop, an internal forwarding rule, normal
   file downloads.
3. Inject attacks (scripted ones tied to the email fixtures, plus random
   background ones on other users). Each attack's events are tagged.
4. Sort everything by time, number the events, and write the ground-truth
   file from the tags, so the ground truth is exactly what was injected.

Same (config, seed) -> byte-identical output. Only numpy's seeded generator
is used for randomness; nothing reads the clock or the network.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

from src.common.geo import (
    ATTACK_FOREIGN, CITIES, HOME_CITIES, TRIP_FOREIGN, city_distance_km,
)
from src.common.schemas import LogEvent
from src.logsim.config import TZ_OFFSET, USER_DOMAIN, SimConfig
from src.logsim.scenarios import FIXTURE_EXPECTATIONS, SCRIPTED_ATTACKS

IST = timezone(timedelta(hours=5, minutes=30))

USER_AGENTS_LAPTOP = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
]
USER_AGENTS_PHONE = [
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Mobile/15E148 Outlook-iOS/4.2445",
    "Mozilla/5.0 (Linux; Android 15; Pixel 8) Outlook-Android/4.2446",
]
USER_AGENTS_ATTACKER = [
    "python-requests/2.32.3",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 HeadlessChrome/131.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0",
]


def parse_ts(s: str) -> datetime:
    return datetime.fromisoformat(s)


def fmt_ts(dt: datetime) -> str:
    return dt.astimezone(IST).replace(microsecond=0).isoformat()


@dataclass
class Device:
    device_id: str
    user_agent: str
    kind: str          # laptop | phone
    ip: str


@dataclass
class UserProfile:
    user: str            # full address, e.g. user042@corp.test
    short: str           # user042
    home_city: str
    work_start_h: float
    work_end_h: float
    devices: list = field(default_factory=list)
    is_fixture_user: bool = False


@dataclass
class _Ev:
    """Event before ids are assigned. `tag` = attack_id or None."""
    dt: datetime
    user: str
    result: str
    ip: str
    city: str
    device_id: str
    user_agent: str
    action: str = "login"
    detail: str = ""
    tag: str | None = None
    seq: int = 0


class _IdPool:
    """Hands out unique device ids so normal and attacker devices never clash."""

    def __init__(self) -> None:
        self.used: set[str] = {"dev-777"}

    def new(self, rng: np.random.Generator) -> str:
        while True:
            d = f"dev-{int(rng.integers(0, 16 ** 6)):06x}"
            if d not in self.used:
                self.used.add(d)
                return d


def _hour_dt(day: datetime, hour: float) -> datetime:
    return day + timedelta(seconds=int(round(hour * 3600)))


class LogSimulator:
    def __init__(self, config: SimConfig | None = None) -> None:
        self.cfg = config or SimConfig()
        self.start = datetime.fromisoformat(self.cfg.start_date).replace(tzinfo=IST)
        self.end = self.start + timedelta(days=self.cfg.days)
        self.ids = _IdPool()
        self.events: list[_Ev] = []
        self.attacks: list[dict] = []
        self.profiles: dict[str, UserProfile] = {}
        self._seq = 0

    # ---------------------------------------------------------------- helpers
    def _rng(self, *parts: int) -> np.random.Generator:
        """Independent stream per purpose, so adding one user or attack does not
        shift the random numbers of every other one."""
        return np.random.default_rng([self.cfg.seed, *parts])

    def _add(self, ev: _Ev) -> None:
        self._seq += 1
        ev.seq = self._seq
        self.events.append(ev)

    def _ev(self, prof: UserProfile, dt: datetime, dev: Device, result="success",
            city: str | None = None, ip: str | None = None, **kw) -> _Ev:
        return _Ev(dt=dt, user=prof.user, result=result, ip=ip or dev.ip,
                   city=city or prof.home_city, device_id=dev.device_id,
                   user_agent=dev.user_agent, **kw)

    # ---------------------------------------------------------------- users
    def _make_users(self) -> None:
        c = self.cfg
        for i in range(1, c.n_users + 1):
            rng = self._rng(1, i)
            short = f"user{i:03d}"
            home = HOME_CITIES[int(rng.integers(0, len(HOME_CITIES)))]
            if short == "user042":
                home = "Bhubaneswar"   # matches the PDF demo story
            start_h = float(np.clip(rng.normal(c.work_start_mean_h, c.work_start_sd_h),
                                    *c.work_start_clip_h))
            start_h = round(start_h * 4) / 4
            end_h = start_h + float(rng.uniform(*c.work_length_h))
            office_ip = f"10.{20 + i // 200}.{i % 200}.{int(rng.integers(2, 250))}"
            devices = [Device(self.ids.new(rng),
                              USER_AGENTS_LAPTOP[int(rng.integers(0, len(USER_AGENTS_LAPTOP)))],
                              "laptop", office_ip)]
            if rng.random() < c.second_device_prob:
                devices.append(Device(self.ids.new(rng),
                                      USER_AGENTS_PHONE[int(rng.integers(0, len(USER_AGENTS_PHONE)))],
                                      "phone",
                                      f"100.{64 + i % 60}.{int(rng.integers(0, 256))}.{int(rng.integers(1, 255))}"))
            self.profiles[short] = UserProfile(
                user=f"{short}@{USER_DOMAIN}", short=short, home_city=home,
                work_start_h=start_h, work_end_h=end_h, devices=devices,
                is_fixture_user=short in c.fixture_users)

    # ---------------------------------------------------------------- normal
    def _normal_user(self, idx: int, prof: UserProfile) -> None:
        c = self.cfg
        rng = self._rng(2, idx)
        quiet = prof.is_fixture_user

        # a business trip: (first_day, last_day, city)
        trip = None
        if not quiet and rng.random() < c.trip_prob:
            first = int(rng.integers(c.warmup_days, c.days - 4))
            length = int(rng.integers(2, 5))
            if rng.random() < c.foreign_trip_share:
                dest = TRIP_FOREIGN[int(rng.integers(0, len(TRIP_FOREIGN)))]
            else:
                others = [x for x in HOME_CITIES if x != prof.home_city]
                dest = others[int(rng.integers(0, len(others)))]
            trip = (first, first + length - 1, dest)
        trip_ip = f"192.0.2.{int(rng.integers(1, 255))}"

        # a replaced laptop from some day onwards
        swap_day = None
        if not quiet and rng.random() < c.new_device_noise_prob:
            swap_day = int(rng.integers(c.warmup_days, c.days))
            new_dev = Device(self.ids.new(rng), prof.devices[0].user_agent, "laptop",
                             prof.devices[0].ip)

        # an internal forwarding rule on some day
        fwd_day = None
        if rng.random() < c.internal_forward_prob:
            fwd_day = int(rng.integers(0, c.days))
            colleague = f"user{int(rng.integers(1, c.n_users + 1)):03d}@{USER_DOMAIN}"

        for d in range(c.days):
            day = self.start + timedelta(days=d)
            weekday = day.weekday() < 5
            devices = list(prof.devices)
            if swap_day is not None and d >= swap_day:
                devices[0] = new_dev

            if weekday:
                n = int(rng.integers(c.weekday_logins[0], c.weekday_logins[1] + 1))
            else:
                n = int(rng.integers(1, 3)) if rng.random() < c.weekend_login_prob else 0

            lo, hi = prof.work_start_h - 0.25, prof.work_end_h
            city, ip_override = prof.home_city, None
            if trip:
                first, last, dest = trip
                if d == first - 1:            # travel day out: mornings only
                    hi = min(hi, 10.0)
                elif first <= d <= last:      # on the trip
                    city, ip_override = dest, trip_ip
                elif d == last + 1:           # travel day back: afternoons only
                    lo = max(lo, 15.0)
            if lo >= hi:
                n, lo, hi = 0, 0.0, 1.0

            hours = sorted(float(h) for h in rng.uniform(lo, hi, size=n))
            if weekday and not quiet and rng.random() < c.late_login_prob:
                hours.append(min(23.9, prof.work_end_h + float(rng.uniform(0.5, 3.5))))

            for h in hours:
                use_phone = len(devices) > 1 and rng.random() < c.phone_use_share
                dev = devices[1] if use_phone else devices[0]
                dt = _hour_dt(day, h)
                ip = ip_override or dev.ip
                if rng.random() < c.fail_prob:
                    k = 2 if rng.random() < 0.3 else 1
                    for j in range(k, 0, -1):
                        back = timedelta(seconds=int(rng.integers(20, 90)) * j)
                        self._add(self._ev(prof, dt - back, dev, "failure", city, ip))
                self._add(self._ev(prof, dt, dev, "success", city, ip))

                if weekday and rng.random() < c.download_prob / max(1, len(hours)):
                    files = int(rng.integers(5, 121))
                    self._add(self._ev(prof, dt + timedelta(minutes=int(rng.integers(3, 40))),
                                       dev, "success", city, ip, action="file_download",
                                       detail=f"files={files}"))

            if fwd_day == d and hours:
                dt = _hour_dt(day, hours[0]) + timedelta(minutes=int(rng.integers(5, 30)))
                self._add(self._ev(prof, dt, devices[0], "success", city, ip_override,
                                   action="mail_forward_rule", detail=f"to={colleague}"))

    # ---------------------------------------------------------------- attacks
    def _attacker_device(self, rng: np.random.Generator, ip: str) -> Device:
        ua = USER_AGENTS_ATTACKER[int(rng.integers(0, len(USER_AGENTS_ATTACKER)))]
        return Device(self.ids.new(rng), ua, "attacker", ip)

    def _inject(self, spec: dict, rng: np.random.Generator) -> None:
        """Turn one attack spec into tagged events and a ground-truth record."""
        prof = self.profiles[spec["user"]]
        kind = spec["kind"]
        at = parse_ts(spec["at"])
        x = dict(spec.get("extra", {}))
        aid = spec["attack_id"]
        own = prof.devices[0]
        signals: list[str] = []
        params: dict = {}
        quiet: tuple[datetime, datetime] | None = None
        evs: list[_Ev] = []

        def tagged(**kw) -> _Ev:
            e = self._ev(prof, tag=aid, **kw)
            evs.append(e)
            return e

        if kind == "impossible_travel":
            city = x.get("city") or ATTACK_FOREIGN[int(rng.integers(0, len(ATTACK_FOREIGN)))]
            ip = x.get("ip") or f"203.0.113.{int(rng.integers(1, 255))}"
            dev = (Device(x["device_id"], USER_AGENTS_ATTACKER[1], "attacker", ip)
                   if "device_id" in x else self._attacker_device(rng, ip))
            gap_min = int(x.get("anchor_minutes_before", rng.integers(15, 91)))
            anchor = at - timedelta(minutes=gap_min)
            # the real user's own sign-in at home just before (not an attack event)
            self._add(self._ev(prof, anchor, own, "success"))
            quiet = (anchor + timedelta(seconds=1), at + timedelta(minutes=45))
            tagged(dt=at, dev=dev, result="success", city=city, ip=ip)
            dist = city_distance_km(prof.home_city, city)
            signals = ["impossible_travel", "new_country", "new_device"]
            params = {"from_city": prof.home_city, "to_city": city, "gap_min": gap_min,
                      "distance_km": round(dist), "speed_kmh": round(dist / (gap_min / 60)),
                      "ip": ip, "device_id": dev.device_id}
            if x.get("post_action") == "mail_forward_rule":
                tagged(dt=at + timedelta(minutes=int(x.get("post_after_min", 15))), dev=dev,
                       city=city, ip=ip, action="mail_forward_rule",
                       detail=f"to={x['forward_to']}")
                signals.append("post_compromise")
                params["post_action"] = "mail_forward_rule"
                params["forward_to"] = x["forward_to"]

        elif kind == "new_country":
            city = x.get("city") or ATTACK_FOREIGN[int(rng.integers(0, len(ATTACK_FOREIGN)))]
            ip = f"203.0.113.{int(rng.integers(1, 255))}"
            quiet_h = float(x.get("quiet_before_h", 10))
            quiet = (at - timedelta(hours=quiet_h), at + timedelta(minutes=30))
            if x.get("new_device"):
                dev = self._attacker_device(rng, ip)
                signals = ["new_country", "new_device"]
            else:
                dev = Device(own.device_id, own.user_agent, "laptop", ip)  # stolen session cookie
                signals = ["new_country"]
            tagged(dt=at, dev=dev, result="success", city=city, ip=ip)
            params = {"city": city, "country": CITIES[city][0], "ip": ip,
                      "device_id": dev.device_id, "quiet_before_h": quiet_h}

        elif kind == "odd_hours":
            dev = own
            tagged(dt=at, dev=dev, result="success")
            signals = ["odd_hours"]
            params = {"hour": at.strftime("%H:%M"),
                      "usual_window": f"{prof.work_start_h:.2f}-{prof.work_end_h:.2f}"}
            quiet = (at - timedelta(hours=1), at + timedelta(hours=1))

        elif kind == "new_device":
            ip = f"198.51.100.{int(rng.integers(1, 255))}"
            dev = self._attacker_device(rng, ip)
            tagged(dt=at, dev=dev, result="success", ip=ip)
            signals = ["new_device"]
            params = {"device_id": dev.device_id, "ip": ip, "city": prof.home_city}

        elif kind == "failure_burst":
            ip = f"198.51.100.{int(rng.integers(1, 255))}"
            dev = self._attacker_device(rng, ip)
            n = int(x.get("failures", rng.integers(5, 10)))
            t = at - timedelta(seconds=int(rng.integers(40, 70)) * n)
            for _ in range(n):
                tagged(dt=t, dev=dev, result="failure", ip=ip)
                t += timedelta(seconds=int(rng.integers(30, 70)))
            tagged(dt=at, dev=dev, result="success", ip=ip)
            signals = ["failure_burst", "new_device"]
            params = {"failures": n, "ip": ip, "device_id": dev.device_id}
            quiet = (at - timedelta(minutes=20), at + timedelta(minutes=5))

        elif kind == "post_compromise":
            ip = f"198.51.100.{int(rng.integers(1, 255))}"
            dev = self._attacker_device(rng, ip)
            tagged(dt=at, dev=dev, result="success", ip=ip)
            post = x.get("post_action") or ("mail_forward_rule" if rng.random() < 0.5 else "file_download")
            after = timedelta(minutes=int(x.get("post_after_min", rng.integers(5, 31))))
            if post == "file_download":
                files = int(x.get("files", rng.integers(300, 901)))
                tagged(dt=at + after, dev=dev, ip=ip, action="file_download", detail=f"files={files}")
                params = {"post_action": post, "files": files}
            else:
                to = x.get("forward_to") or f"inbox{int(rng.integers(100, 999))}@relay-mail.example"
                tagged(dt=at + after, dev=dev, ip=ip, action="mail_forward_rule", detail=f"to={to}")
                params = {"post_action": post, "forward_to": to}
            params.update({"ip": ip, "device_id": dev.device_id})
            signals = ["new_device", "post_compromise"]
        else:
            raise ValueError(f"unknown attack kind {kind}")

        for e in evs:
            self._add(e)
        if quiet:
            q0, q1 = quiet
            self.events = [e for e in self.events
                           if not (e.user == prof.user and e.tag is None and q0 <= e.dt <= q1)]
        self.attacks.append({
            "attack_id": aid, "user": prof.user, "type": kind, "signals": signals,
            "start": fmt_ts(min(e.dt for e in evs)), "end": fmt_ts(max(e.dt for e in evs)),
            "params": params, "linked_msg_ids": spec.get("linked", []),
            "scripted": spec.get("scripted", False), "note": spec.get("note", ""),
            "event_ids": [],   # filled after ids are assigned
        })

    def _background_specs(self) -> list[dict]:
        c = self.cfg
        rng = self._rng(3)
        pool = [u for u in sorted(self.profiles) if u not in c.fixture_users]
        kinds = ["impossible_travel", "new_country", "odd_hours", "new_device",
                 "failure_burst", "post_compromise"]
        need = len(kinds) * c.attacks_per_type
        if need > len(pool):
            raise ValueError("not enough non-fixture users for background attacks")
        chosen = [pool[i] for i in rng.permutation(len(pool))[:need]]
        specs, k = [], 0
        for kind in kinds:
            for _ in range(c.attacks_per_type):
                u = chosen[k]
                k += 1
                prof = self.profiles[u]
                day_i = int(rng.integers(c.warmup_days, c.days - 1))
                day = self.start + timedelta(days=day_i)
                if kind == "odd_hours":
                    h = float(rng.uniform(1.0, 4.5))
                elif kind == "new_country":
                    # weekend afternoon, when the real user is usually not signed in
                    while day.weekday() < 5:
                        day += timedelta(days=1)
                    if day >= self.end:
                        day -= timedelta(days=7)
                    h = float(rng.uniform(13.0, 18.0))
                else:
                    h = float(rng.uniform(prof.work_start_h + 1, prof.work_end_h - 1))
                specs.append({"attack_id": f"atk-{k:03d}", "user": u, "kind": kind,
                              "at": fmt_ts(_hour_dt(day, h)), "linked": [], "extra": {},
                              "note": "background attack on a user with no fixture email"})
        return specs

    # ---------------------------------------------------------------- run
    def run(self) -> tuple[list[LogEvent], dict]:
        self._make_users()
        for i, short in enumerate(sorted(self.profiles), start=1):
            self._normal_user(i, self.profiles[short])
        for j, spec in enumerate(SCRIPTED_ATTACKS):
            self._inject({**spec, "scripted": True}, self._rng(4, j))
        for j, spec in enumerate(self._background_specs()):
            self._inject(spec, self._rng(5, j))

        self.events = [e for e in self.events if self.start <= e.dt < self.end]
        self.events.sort(key=lambda e: (e.dt, e.user, e.seq))
        out: list[LogEvent] = []
        by_attack: dict[str, list[str]] = {}
        for n, e in enumerate(self.events, start=1):
            eid = f"ev-{n:06d}"
            country, lat, lon = CITIES[e.city]
            out.append(LogEvent(event_id=eid, ts=fmt_ts(e.dt), user=e.user, result=e.result,
                                ip=e.ip, country=country, city=e.city, lat=lat, lon=lon,
                                device_id=e.device_id, user_agent=e.user_agent,
                                action=e.action, detail=e.detail))
            if e.tag:
                by_attack.setdefault(e.tag, []).append(eid)
        for a in self.attacks:
            a["event_ids"] = by_attack.get(a["attack_id"], [])
        self.attacks.sort(key=lambda a: (a["start"], a["attack_id"]))

        truth = {
            "seed": self.cfg.seed,
            "config_fingerprint": self.cfg.fingerprint(),
            "start": fmt_ts(self.start), "end": fmt_ts(self.end),
            "timezone": TZ_OFFSET,
            "n_users": self.cfg.n_users, "n_events": len(out),
            "warmup_days": self.cfg.warmup_days,
            "attacks": self.attacks,
            "fixture_expectations": FIXTURE_EXPECTATIONS,
            "users": {p.user: {"home_city": p.home_city,
                               "work_window": [p.work_start_h, round(p.work_end_h, 2)],
                               "n_devices": len(p.devices)}
                      for p in self.profiles.values()},
        }
        return out, truth


def write_outputs(events: list[LogEvent], truth: dict, out_dir: str | Path,
                  config: SimConfig) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"events": out / "auth_events.jsonl",
             "truth": out / "ground_truth.json",
             "config": out / "logsim_config.json"}
    with paths["events"].open("w", encoding="utf-8", newline="\n") as f:
        for ev in events:
            f.write(json.dumps(ev.to_dict(), sort_keys=False, ensure_ascii=True) + "\n")
    paths["truth"].write_text(json.dumps(truth, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    paths["config"].write_text(json.dumps(config.to_dict(), indent=2) + "\n", encoding="utf-8")
    return paths


def generate(seed: int = 2027, out_dir: str | Path = "data/logs",
             config: SimConfig | None = None) -> dict[str, Path]:
    cfg = config or SimConfig()
    cfg.seed = seed
    events, truth = LogSimulator(cfg).run()
    return write_outputs(events, truth, out_dir, cfg)


def load_events(path: str | Path) -> list[LogEvent]:
    with Path(path).open(encoding="utf-8") as f:
        return [LogEvent.from_dict(json.loads(line)) for line in f if line.strip()]
