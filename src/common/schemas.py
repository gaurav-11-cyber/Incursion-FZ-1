"""Shared data shapes (see project document, "Shared data shapes").

ExtractedLink has the documented fields PLUS two optional ones that Phase 1 needed:
  payload_type  - what the thing is: url | upi | phone | wifi | email | sms | other
  resolved_url  - the destination from the LOCAL mock shortener table (None otherwise)
Both have defaults, so code written against the original shape keeps working.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import List, Optional


@dataclass
class Message:
    id: str
    received_at: str
    recipient: str
    sender: str
    subject: str
    body_text: str
    attachments: List[str] = field(default_factory=list)
    label: Optional[str] = None  # only for our own fixtures/tests; NEVER a model input

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ExtractedLink:
    msg_id: str
    source: str          # plain_text | html_href | qr_image | qr_pdf
    raw_value: str
    defanged: str
    is_shortener: bool = False
    resolved_via: str = "none"   # none | mock_table | unresolved
    payload_type: str = "url"
    resolved_url: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


# ---- Phase 2 (classify output) ----
from dataclasses import dataclass as _dc, field as _field
from typing import List as _List, Optional as _Optional


@_dc
class LinkScore:
    msg_id: str
    url: str  # defanged form, for display
    url_score: float
    text_score: _Optional[float]  # None when no message wording was given
    final_score: float
    top_reasons: _List[str] = _field(default_factory=list)
