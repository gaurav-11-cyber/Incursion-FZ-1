"""Display safety: defang anything link-like or IP-like before it reaches a screen or a report.

This only rewrites text. It never opens, resolves or fetches anything.
"""
from __future__ import annotations

import re

_SCHEME = re.compile(r"\bhttps?://", re.I)
_IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
_HOST = re.compile(r"\b((?:[a-z0-9-]+\.)+)(example|test|invalid|localhost)\b", re.I)


def defang_text(value) -> str:
    """hxxp:// for schemes, [.] for IPv4 dots and for reserved-TLD hostnames. Safe to run twice."""
    s = "" if value is None else str(value)
    s = _SCHEME.sub(lambda m: m.group(0).replace("http", "hxxp").replace("HTTP", "hxxp"), s)
    s = _IPV4.sub(r"\1[.]\2[.]\3[.]\4", s)
    s = _HOST.sub(lambda m: (m.group(1) + m.group(2)).replace(".", "[.]"), s)
    return s


def refang_for_scoring(url: str) -> str:
    """Undo defanging so a LinkScorer sees the original text. Text only, no network."""
    return str(url).replace("hxxp", "http").replace("[.]", ".").strip()
