"""Reason table + rule-only baseline scorer.

One table drives two things:
  * the rule-only baseline (hand-written points, no machine learning), and
  * the plain-English "top reasons" shown next to a model score.
"""
from __future__ import annotations

from typing import Callable, Dict, List, Optional, Tuple

from .features import extract_features

# (key, analyst-facing text, rule points, predicate, feature whose model importance ranks the reason)
REASON_TABLE: List[Tuple[str, str, float, Callable[[Dict], bool], str]] = [
    ("brand_sub", "brand word in subdomain", 3, lambda f: f["brand_in_subdomain"] == 1, "brand_in_subdomain"),
    ("brand_dom", "brand name inside an unofficial domain", 3, lambda f: f["brand_in_domain_unofficial"] == 1, "brand_in_domain_unofficial"),
    ("brand_path", "brand name in the path of an unrelated site", 2, lambda f: f["brand_in_path_unofficial"] == 1, "brand_in_path_unofficial"),
    ("lookalike", "lookalike spelling of a known brand", 3, lambda f: f["brand_lookalike"] == 1, "brand_lookalike"),
    ("punycode", "punycode (lookalike characters)", 2, lambda f: f["has_punycode"] == 1, "has_punycode"),
    ("ip_host", "IP address instead of a domain name", 3, lambda f: f["has_ip_host"] == 1, "has_ip_host"),
    ("at_sign", "'@' symbol hides the real host", 2, lambda f: f["has_at"] == 1, "has_at"),
    ("tld_in_sub", "fake domain ending inside the subdomain", 3, lambda f: f["tld_in_subdomain"] == 1, "tld_in_subdomain"),
    ("susp_tld", "suspicious TLD", 2, lambda f: f["tld_suspicious"] == 1, "tld_suspicious"),
    ("free_host", "free hosting platform", 1, lambda f: f["is_free_hosting"] == 1, "is_free_hosting"),
    ("shortener", "uses a URL shortener", 2, lambda f: f["is_shortener"] == 1, "is_shortener"),
    ("hyphens", "hyphens in domain", 1, lambda f: f["num_hyphens_host"] >= 2, "num_hyphens_host"),
    ("deep_sub", "deeply nested subdomains", 2, lambda f: f["subdomain_depth"] >= 3, "subdomain_depth"),
    ("words_host", "login/verify-style words in domain", 1, lambda f: f["suspicious_words_host"] >= 1, "suspicious_words_host"),
    ("words_path", "login/verify-style words in path", 1, lambda f: f["suspicious_words_path"] >= 2, "suspicious_words_path"),
    ("long_url", "unusually long link", 1, lambda f: f["url_length"] >= 75, "url_length"),
    ("random_host", "random-looking domain name", 1, lambda f: f["entropy_host"] >= 3.8 and f["host_length"] >= 14 and f["num_hyphens_host"] == 0, "entropy_host"),
    ("redirect", "redirect parameter inside the link", 1, lambda f: f["has_redirect_param"] == 1, "has_redirect_param"),
    ("digits", "many digits in domain", 1, lambda f: f["num_digits_host"] >= 4, "num_digits_host"),
    ("port", "non-standard port", 1, lambda f: f["has_port"] == 1, "has_port"),
    ("dbl_slash", "double slash in path", 1, lambda f: f["double_slash_in_path"] == 1, "double_slash_in_path"),
    ("pct", "heavy percent-encoding", 1, lambda f: f["pct_encoded_count"] >= 3, "pct_encoded_count"),
]

RULE_MAX_POINTS = 6.0  # points at which the rule score reaches 1.0
REASON_TABLE_POINTS = [(k, t, pts) for k, t, pts, _p, _i in REASON_TABLE]


def triggered_reasons(feats: Dict) -> List[Tuple[str, str, float, str]]:
    """All reasons that fire: (key, text, points, importance_feature)."""
    return [(k, t, pts, imp) for k, t, pts, pred, imp in REASON_TABLE if pred(feats)]


def rule_score(url: str, is_shortener: Optional[bool] = None) -> Tuple[float, List[str]]:
    """Baseline 2: hand-written rules only. Returns (score 0..1, reasons by points)."""
    feats = extract_features(url, is_shortener=is_shortener)
    hit = triggered_reasons(feats)
    points = sum(h[2] for h in hit)
    ordered = [h[1] for h in sorted(hit, key=lambda h: -h[2])]
    return min(1.0, points / RULE_MAX_POINTS), ordered


def rank_reasons(feats: Dict, importances: Optional[Dict[str, float]] = None, k: int = 3) -> List[str]:
    """Top-k reasons for a link, ranked by how much the trained model relies on each feature.
    If no importances are known, rank by the rule points instead."""
    hit = triggered_reasons(feats)
    max_pts = max(h[2] for h in REASON_TABLE_POINTS) if hit else 1.0
    top_imp = max(importances.values()) if importances else 0.0

    def key(h):
        imp = (importances.get(h[3], 0.0) / top_imp) if top_imp else 0.0
        return -(imp + h[2] / max_pts)  # model reliance + analyst-meaningful rule weight

    hit.sort(key=key)
    return [h[1] for h in hit[:k]]
