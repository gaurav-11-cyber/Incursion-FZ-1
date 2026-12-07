"""Load a message fixture (.json in our Message shape, or a real .eml file).

Returns a ParsedEmail: the Message, optional HTML body, and the attachment bytes.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import timezone
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_to_datetime
from pathlib import Path
from typing import List, Optional, Tuple

from src.common.schemas import Message

log = logging.getLogger(__name__)


@dataclass
class ParsedEmail:
    message: Message
    html: Optional[str] = None
    blobs: List[Tuple[str, bytes]] = field(default_factory=list)  # (filename, bytes)


def load_json_fixture(path: Path) -> ParsedEmail:
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    msg = Message(
        id=data["id"],
        received_at=data["received_at"],
        recipient=data["recipient"],
        sender=data["sender"],
        subject=data.get("subject", ""),
        body_text=data.get("body_text", ""),
        attachments=list(data.get("attachments", [])),
        label=data.get("label"),
    )
    blobs = []
    for name in msg.attachments:
        f = path.parent / name
        if f.exists():
            blobs.append((name, f.read_bytes()))
        else:
            log.warning("%s: attachment %s not found next to the fixture", msg.id, name)
    return ParsedEmail(msg, None, blobs)


def load_eml(path: Path) -> ParsedEmail:
    path = Path(path)
    with open(path, "rb") as f:
        em = BytesParser(policy=policy.default).parse(f)

    plain = em.get_body(preferencelist=("plain",))
    html = em.get_body(preferencelist=("html",))
    body_text = plain.get_content() if plain is not None else ""
    html_text = html.get_content() if html is not None else None

    received = ""
    if em["Date"]:
        try:
            dt = parsedate_to_datetime(str(em["Date"]))
            received = dt.isoformat() if dt.tzinfo else dt.replace(tzinfo=timezone.utc).isoformat()
        except Exception:
            received = str(em["Date"])

    blobs: List[Tuple[str, bytes]] = []
    for i, part in enumerate(em.iter_attachments()):
        payload = part.get_payload(decode=True)
        if payload:
            blobs.append((part.get_filename() or f"attachment-{i}", payload))
    # inline images (Content-ID) are not "attachments" to the stdlib, so add them too
    for part in em.walk():
        if part.get_content_maintype() == "image" and part.get("Content-ID") and \
                part.get_content_disposition() == "inline":
            payload = part.get_payload(decode=True)
            if payload:
                blobs.append((part.get_filename() or part["Content-ID"].strip("<>"), payload))

    msg = Message(
        id=str(em["X-Fixture-Id"] or path.stem),
        received_at=received,
        recipient=parseaddr(str(em["To"] or ""))[1].lower(),
        sender=parseaddr(str(em["From"] or ""))[1].lower(),
        subject=str(em["Subject"] or ""),
        body_text=body_text,
        attachments=[n for n, _ in blobs],
        label=(str(em["X-Fixture-Label"]) if em["X-Fixture-Label"] else None),
    )
    return ParsedEmail(msg, html_text, blobs)


def load_message(path) -> ParsedEmail:
    path = Path(path)
    if path.suffix.lower() == ".eml":
        return load_eml(path)
    if path.suffix.lower() == ".json":
        return load_json_fixture(path)
    raise ValueError(f"Unsupported message file type: {path.suffix}")
