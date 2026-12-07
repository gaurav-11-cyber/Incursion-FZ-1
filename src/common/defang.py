"""Defang helper: make a link safe to show on screen or in docs.

http://paytm-verify-login.example/a?id=1  ->  hxxp://paytm-verify-login[.]example/a?id=1
"""
import re

_SCHEME = re.compile(r"^(h)(tt)(ps?)(://)", re.IGNORECASE)


def defang(value: str) -> str:
    """Replace the scheme with hxxp(s) and every dot with [.] so it cannot be clicked."""
    if not value:
        return value
    out = _SCHEME.sub(lambda m: "hxx" + m.group(3) + m.group(4), value)
    out = out.replace(".", "[.]")
    return out


def is_defanged(value: str) -> bool:
    return "[.]" in value or value.lower().startswith("hxxp")
