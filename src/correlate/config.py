from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class CorrelateConfig:
    window_h: float = 72.0
    time_tau_h: float = 36.0
    chain_gap_h: float = 72.0

    w_link: float = 0.35
    w_time: float = 0.25
    w_trail: float = 0.40
    join_threshold: float = 0.55

    min_trail: float = 0.35

    rescue_trail: float = 0.50
    rescue_link_floor: float = 0.30
    rescue_window_h: float = 24.0

    trail_weights: dict = field(default_factory=lambda: {
        "novel_device": 0.25,
        "novel_ip": 0.10,
        "novel_country": 0.15,
        "post_compromise": 0.30,
        "multi_event_chain": 0.10,
        "shared_infra": 0.10,
        "link_domain_in_trail": 0.30,
    })

    login_actions: tuple = ("login", "signin", "sign_in", "sign-in", "auth", "authenticate", "logon")

    high_confidence: float = 0.80
