"""Pull http(s) links out of plain text and out of HTML. Text only, no network."""
from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import List

_URL_RE = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)
_TRAILING = ".,;:!?"


def extract_text_urls(text: str) -> List[str]:
    urls: List[str] = []
    for m in _URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(_TRAILING)
        if u not in urls:
            urls.append(u)
    return urls


class _HrefParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs: List[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "a":
            return
        for k, v in attrs:
            if k.lower() == "href" and v and v.lower().startswith(("http://", "https://")):
                v = v.strip()
                if v not in self.hrefs:
                    self.hrefs.append(v)


def extract_html_hrefs(html: str) -> List[str]:
    p = _HrefParser()
    try:
        p.feed(html or "")
    except Exception:
        pass
    return p.hrefs
