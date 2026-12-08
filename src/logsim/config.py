"""Settings for the log simulator.

Every number that shapes the simulated behaviour lives here, so the data
document can quote it and a run can be reproduced from (config, seed).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field

TZ_OFFSET = "+05:30"
USER_DOMAIN = "corp.test"


@dataclass
class SimConfig:
    seed: int = 2027
    n_users: int = 100
    start_date: str = "2026-11-16"      # first simulated day (IST)
    days: int = 30                      # 2026-11-16 .. 2026-12-15
    warmup_days: int = 7                # no attacks injected in the first week

    # normal working pattern
    work_start_mean_h: float = 9.0      # usual start hour, per user ~ N(mean, sd)
    work_start_sd_h: float = 0.75
    work_start_clip_h: tuple = (7.0, 11.5)
    work_length_h: tuple = (8.5, 10.0)  # uniform range of the working-day length
    weekday_logins: tuple = (2, 5)      # successful sign-ins per weekday, inclusive
    weekend_login_prob: float = 0.15    # chance of any sign-in on a weekend day
    second_device_prob: float = 0.6     # share of users who also use a phone
    phone_use_share: float = 0.3        # share of sign-ins from the phone, if any

    # everyday noise (gives the detectors honest false alarms to deal with)
    fail_prob: float = 0.04             # a typo before a sign-in (1 or 2 failures)
    late_login_prob: float = 0.02       # per weekday: one sign-in 0.5-3.5 h after work
    trip_prob: float = 0.15             # per user per month: one 2-4 day trip
    foreign_trip_share: float = 0.2     # share of trips that go abroad
    new_device_noise_prob: float = 0.05 # per user per month: laptop replaced
    internal_forward_prob: float = 0.05 # per user per month: forward rule to a colleague
    download_prob: float = 0.10         # per weekday: one normal download of 5-120 files

    # injected background attacks (on users who received no fixture email)
    attacks_per_type: int = 6

    # users that appear in the email fixtures: kept free of trips, late logins
    # and laptop swaps so that Phase 4's expected joins are unambiguous
    fixture_users: list = field(default_factory=lambda: [
        "user011", "user017", "user019", "user023", "user031",
        "user042", "user058", "user064", "user070",
    ])

    def to_dict(self) -> dict:
        return asdict(self)

    def fingerprint(self) -> str:
        blob = json.dumps(self.to_dict(), sort_keys=True).encode()
        return hashlib.sha256(blob).hexdigest()[:16]
