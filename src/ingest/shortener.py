"""Mock URL-shortener resolver.

Safety rule: shortened links are NEVER resolved over the network. We only look
them up in a local table (data/fixtures/short_links.json). A shortener that is
not in the table stays "unresolved".
"""
from __future__ import annotations

import json
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit

from src.common.config import MAX_SHORTENER_HOPS, SHORT_LINKS_PATH, SHORTENER_DOMAINS

_table_cache: Optional[Dict[str, str]] = None


def _norm(url: str) -> str:
    """Lowercase scheme + host, drop a trailing slash, so lookups are forgiving."""
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower()
    path = parts.path.rstrip("/")
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme.lower()}://{host}{path}{query}"


def load_table(path=SHORT_LINKS_PATH, refresh: bool = False) -> Dict[str, str]:
    global _table_cache
    if _table_cache is None or refresh:
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except FileNotFoundError:
            raw = {}
        _table_cache = {_norm(k): v for k, v in raw.items() if not k.startswith("_")}
    return _table_cache


def host_of(url: str) -> str:
    return (urlsplit(url.strip()).hostname or "").lower()


def is_shortener(url: str) -> bool:
    host = host_of(url)
    if not host:
        return False
    if host in SHORTENER_DOMAINS:
        return True
    return any(host_of(k) == host for k in load_table())


def resolve(url: str) -> Tuple[Optional[str], str]:
    """Return (resolved_url, resolved_via).

    resolved_via: "none" (not a shortener), "mock_table" (found locally),
                  "unresolved" (a shortener we have no local answer for).
    """
    if not is_shortener(url):
        return None, "none"
    table = load_table()
    current = url
    hit = False
    for _ in range(MAX_SHORTENER_HOPS):
        nxt = table.get(_norm(current))
        if nxt is None:
            break
        hit = True
        current = nxt
        if not is_shortener(current):
            break
    if hit:
        return current, "mock_table"
    return None, "unresolved"
