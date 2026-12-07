"""Phase 1 pipeline: message in -> list of ExtractedLink out.

Safety: this module makes no network calls. Decoding a QR is pixel work only,
and shortened links go through the local mock table (see shortener.py).
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Iterable, List, Tuple

from src.common.config import EMAILS_DIR
from src.common.defang import defang
from src.common.schemas import ExtractedLink
from src.ingest import qr_decoder, shortener
from src.ingest.email_parser import ParsedEmail, load_message
from src.ingest.pdf_reader import is_pdf, pdf_to_images
from src.ingest.url_extractor import extract_html_hrefs, extract_text_urls


def _make_link(msg_id: str, source: str, value: str) -> ExtractedLink:
    ptype = qr_decoder.classify_payload(value) if source.startswith("qr_") else "url"
    resolved, via = (None, "none")
    shortened = False
    if ptype == "url":
        shortened = shortener.is_shortener(value)
        resolved, via = shortener.resolve(value)
    return ExtractedLink(
        msg_id=msg_id,
        source=source,
        raw_value=value,
        defanged=defang(value),
        is_shortener=shortened,
        resolved_via=via,
        payload_type=ptype,
        resolved_url=resolved,
    )


def ingest_parsed(parsed: ParsedEmail) -> List[ExtractedLink]:
    msg = parsed.message
    links: List[ExtractedLink] = []
    seen: set = set()

    def add(source: str, value: str):
        key = (source, value)
        if key not in seen:
            seen.add(key)
            links.append(_make_link(msg.id, source, value))

    for u in extract_text_urls(msg.body_text):
        add("plain_text", u)
    for u in extract_html_hrefs(parsed.html or ""):
        add("html_href", u)

    for _name, data in parsed.blobs:
        if is_pdf(data):
            for page_img in pdf_to_images(data):
                for d in qr_decoder.decode_bytes(page_img):
                    add("qr_pdf", d.payload)
        else:
            for d in qr_decoder.decode_bytes(data):
                add("qr_image", d.payload)
    return links


def ingest_file(path) -> Tuple[ParsedEmail, List[ExtractedLink]]:
    parsed = load_message(path)
    return parsed, ingest_parsed(parsed)


def message_files(folder: Path = EMAILS_DIR) -> Iterable[Path]:
    folder = Path(folder)
    return sorted(p for p in folder.iterdir() if p.suffix.lower() in (".json", ".eml"))


def ingest_folder(folder: Path = EMAILS_DIR):
    """Yield (message, links, milliseconds) for every fixture message."""
    for p in message_files(folder):
        t0 = time.perf_counter()
        parsed, links = ingest_file(p)
        yield parsed.message, links, (time.perf_counter() - t0) * 1000.0
