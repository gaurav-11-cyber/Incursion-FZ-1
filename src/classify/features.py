"""URL-lexical features. Uses ONLY the URL text. No network, no DNS, no page fetch.

The scheme (http/https) and a leading "www." are deliberately NOT features: our benign
training URLs are built from bare domains, so those two would leak the data source
instead of measuring phishing.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from . import brands as B

# Ordered list of every feature we compute.
FEATURE_NAMES: List[str] = [
    "url_length", "host_length", "path_length", "query_length",
    "num_dots_host", "num_dots_url", "num_hyphens_host", "num_hyphens_url",
    "num_digits_host", "digit_ratio_host", "num_digits_url", "num_underscores",
    "num_query_params", "has_at", "has_ip_host", "subdomain_depth",
    "tld_suspicious", "tld_cc", "path_segments", "entropy_host", "entropy_path",
    "brand_in_subdomain", "brand_in_domain_unofficial", "brand_in_path_unofficial",
    "brand_lookalike", "has_punycode", "has_non_ascii", "homoglyph_digits",
    "suspicious_words_host", "suspicious_words_path", "tld_in_subdomain",
    "is_free_hosting", "has_port", "double_slash_in_path", "pct_encoded_count",
    "longest_label_len", "has_redirect_param", "file_ext_script", "is_shortener",
]

# The model does not get is_shortener: shorteners are all benign-looking hosts in Tranco, so
# training would learn the wrong lesson. Shortener risk is applied as a documented uplift.
MODEL_FEATURES: List[str] = [f for f in FEATURE_NAMES if f != "is_shortener"]

# Features that come from the host only (used for the "host-only" ablation, which shows how
# much the model leans on path/query shape that our synthetic benign paths cannot fully match).
HOST_ONLY_FEATURES: List[str] = [
    "host_length", "num_dots_host", "num_hyphens_host", "num_digits_host", "digit_ratio_host",
    "has_ip_host", "subdomain_depth", "tld_suspicious", "tld_cc", "entropy_host",
    "brand_in_subdomain", "brand_in_domain_unofficial", "brand_lookalike", "has_punycode",
    "has_non_ascii", "homoglyph_digits", "suspicious_words_host", "tld_in_subdomain",
    "is_free_hosting", "longest_label_len",
]

_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_IP_DECIMAL = re.compile(r"^\d{8,10}$")
_IP_HEX = re.compile(r"^0x[0-9a-f]{6,8}$")
_TOKEN_SPLIT = re.compile(r"[.\-_]")
_HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


@dataclass
class ParsedURL:
    host: str
    port: Optional[int]
    path: str
    query: str
    netloc_has_at: bool
    ipv6: bool
    no_scheme: str  # url text without the scheme, used for length features


def parse_url(url: str) -> ParsedURL:
    """Parse text only. Never raises: a broken URL still gets a best-effort parse."""
    raw = (url or "").strip()
    text = raw if "://" in raw else "http://" + raw.lstrip("/")
    try:
        sp = urlsplit(text)
        host = (sp.hostname or "").lower().rstrip(".")
        try:
            port = sp.port
        except ValueError:
            port = None
        netloc = sp.netloc
        path, query = sp.path, sp.query
    except ValueError:
        body = text.split("://", 1)[1]
        netloc = re.split(r"[/?#]", body, maxsplit=1)[0]
        host = netloc.split("@")[-1].split(":")[0].lower()
        port, path, query = None, "/" + body.split("/", 1)[-1] if "/" in body else "", ""
    no_scheme = text.split("://", 1)[1]
    return ParsedURL(host, port, path, query, "@" in netloc, netloc.endswith("]") or netloc.startswith("["), no_scheme)


def is_ip_host(host: str, ipv6: bool = False) -> bool:
    return bool(ipv6 or _IPV4.match(host) or _IP_DECIMAL.match(host) or _IP_HEX.match(host))


def split_host(host: str, ip: bool = False):
    """Return (subdomain_labels, registered_domain, suffix). Small offline suffix logic."""
    if ip or not host:
        return [], host, ""
    labels = host.split(".")
    if len(labels) == 1:
        return [], host, ""
    suffix_len = 1
    if len(labels) >= 3 and ".".join(labels[-2:]) in B.MULTI_SUFFIXES:
        suffix_len = 2
    if len(labels) <= suffix_len:
        return [], host, ".".join(labels[-suffix_len:])
    suffix = ".".join(labels[-suffix_len:])
    registered = ".".join(labels[-(suffix_len + 1):])
    return labels[:-(suffix_len + 1)], registered, suffix


def group_key(url: str) -> str:
    """Identity used to keep one host from appearing in two data splits."""
    p = parse_url(url)
    ip = is_ip_host(p.host, p.ipv6)
    _, reg, _ = split_host(p.host, ip)
    for fh in B.FREE_HOSTING:
        if p.host == fh or p.host.endswith("." + fh):
            return p.host  # free hosting: the subdomain is the real identity
    return reg or p.host


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _brand_hits(text: str) -> List[str]:
    """Brand words found in text (host labels or path). Short brands need a whole token."""
    low = text.lower()
    tokens = set(t for t in _TOKEN_SPLIT.split(low.replace("/", ".").replace("?", ".").replace("=", ".")) if t)
    hits = []
    for brand in B.BRANDS:
        if len(brand) <= B.SHORT_BRAND_LEN:
            if brand in tokens:
                hits.append(brand)
        elif brand in low:
            hits.append(brand)
    return hits


def _is_official(registered: str, brand: str) -> bool:
    return registered in B.BRANDS[brand]


def _count_words(text: str) -> int:
    low = text.lower()
    return sum(1 for w in B.SUSPICIOUS_WORDS if w in low)


def extract_features(url: str, is_shortener: Optional[bool] = None) -> Dict[str, float]:
    """Return every feature in FEATURE_NAMES for one URL string."""
    p = parse_url(url)
    host = p.host
    ip = is_ip_host(host, p.ipv6)
    sub_labels, registered, suffix = split_host(host, ip)
    tld = suffix.split(".")[-1] if suffix else ""
    sub_clean = [l for l in sub_labels if l != "www"]
    path_q = p.path + ("?" + p.query if p.query else "")
    full_low = p.no_scheme.lower()

    # --- brand features ---
    sub_text = ".".join(sub_clean)
    reg_label = registered.split(".")[0] if registered else ""
    sub_brands = [b for b in _brand_hits(sub_text) if not _is_official(registered, b)] if sub_text else []
    dom_brands = [b for b in _brand_hits(reg_label) if not _is_official(registered, b)] if reg_label and not ip else []
    path_brands = [b for b in _brand_hits(path_q) if not _is_official(registered, b)]

    # lookalike: after swapping digits/symbols for letters a brand appears that was NOT there before
    lookalike = 0
    host_nodots = host.replace("rn", "m").replace("vv", "w")
    norm = host_nodots.translate(_HOMOGLYPH)
    if norm != host_nodots or host_nodots != host:
        raw_hits = set(_brand_hits(host))
        for b in _brand_hits(norm):
            if b not in raw_hits and not _is_official(registered, b):
                lookalike = 1
                break

    # a label that mixes letters and digits with a digit sitting between letters, e.g. "paypa1l"
    homoglyph_digits = sum(1 for l in host.split(".") if re.search(r"[a-z]\d[a-z]", l))

    shortener = bool(is_shortener) if is_shortener is not None else (
        host in B.SHORTENERS or registered in B.SHORTENERS)

    tld_class_susp = int(tld in B.SUSPICIOUS_TLDS)
    tld_cc = int(len(tld) == 2 and tld.isalpha() and tld not in {"co", "me", "io", "ai", "tv"})
    # tld-looking words used as subdomain labels ("paypal.com.secure-pay.xyz")
    tld_in_sub = int(any(l in {"com", "net", "org", "co", "gov", "edu"} for l in sub_clean))

    free_host = int(any(host == fh or host.endswith("." + fh) for fh in B.FREE_HOSTING))
    non_standard_port = int(p.port is not None and p.port not in (80, 443))
    params = [q for q in p.query.split("&") if q] if p.query else []
    segments = [s for s in p.path.split("/") if s]
    digits_host = sum(c.isdigit() for c in host)
    labels = host.split(".") if host else [""]

    feats = {
        "url_length": len(p.no_scheme),
        "host_length": len(host),
        "path_length": len(p.path),
        "query_length": len(p.query),
        "num_dots_host": host.count("."),
        "num_dots_url": p.no_scheme.count("."),
        "num_hyphens_host": host.count("-"),
        "num_hyphens_url": p.no_scheme.count("-"),
        "num_digits_host": digits_host,
        "digit_ratio_host": digits_host / len(host) if host else 0.0,
        "num_digits_url": sum(c.isdigit() for c in p.no_scheme),
        "num_underscores": p.no_scheme.count("_"),
        "num_query_params": len(params),
        "has_at": int("@" in p.no_scheme),
        "has_ip_host": int(ip),
        "subdomain_depth": len(sub_clean),
        "tld_suspicious": tld_class_susp,
        "tld_cc": tld_cc,
        "path_segments": len(segments),
        "entropy_host": entropy(host),
        "entropy_path": entropy(path_q),
        "brand_in_subdomain": int(bool(sub_brands)),
        "brand_in_domain_unofficial": int(bool(dom_brands)),
        "brand_in_path_unofficial": int(bool(path_brands)),
        "brand_lookalike": lookalike,
        "has_punycode": int("xn--" in host),
        "has_non_ascii": int(any(ord(c) > 127 for c in host)),
        "homoglyph_digits": homoglyph_digits,
        "suspicious_words_host": _count_words(host),
        "suspicious_words_path": _count_words(path_q),
        "tld_in_subdomain": tld_in_sub,
        "is_free_hosting": free_host,
        "has_port": non_standard_port,
        "double_slash_in_path": int("//" in p.path),
        "pct_encoded_count": len(re.findall(r"%[0-9a-fA-F]{2}", p.no_scheme)),
        "longest_label_len": max(len(l) for l in labels),
        "has_redirect_param": int(any(r in full_low for r in B.REDIRECT_PARAMS) and "http" in p.query.lower()),
        "file_ext_script": int(p.path.lower().endswith(B.SCRIPT_EXTENSIONS)),
        "is_shortener": int(shortener),
    }
    return feats


def feature_vector(url: str, names: Optional[List[str]] = None, is_shortener: Optional[bool] = None) -> List[float]:
    f = extract_features(url, is_shortener=is_shortener)
    return [float(f[n]) for n in (names or MODEL_FEATURES)]
