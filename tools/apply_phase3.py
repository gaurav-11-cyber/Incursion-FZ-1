"""Idempotent Phase 3 patcher. Safe to run any number of times.

What it does:
1. Appends the LogEvent and Alert dataclasses to src/common/schemas.py,
   inside marker comments (replaced in place on later runs).
2. Adds or refreshes Phase 3 sections in README.md, docs/ARCHITECTURE.md and
   docs/DATA_AND_ASSUMPTIONS.md, inside <!-- phase3:... --> markers.
   Text outside the markers is never touched.

Run from the repo root:  python tools/apply_phase3.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"

SCHEMA_START = "# >>> phase3:schemas"
SCHEMA_END = "# <<< phase3:schemas"


def _replace_or_append(text: str, start: str, end: str, block: str) -> tuple[str, str]:
    pattern = re.compile(re.escape(start) + r".*?" + re.escape(end) + r"[^\n]*", re.S)
    if pattern.search(text):
        new = pattern.sub(lambda _: block.strip(), text, count=1)
        return new, "refreshed"
    sep = "" if text.endswith("\n\n") else ("\n" if text.endswith("\n") else "\n\n")
    return text + sep + "\n" + block.strip() + "\n", "added"


def patch_schemas() -> str:
    path = ROOT / "src" / "common" / "schemas.py"
    if not path.exists():
        return f"SKIP {path} (not found)"
    text = path.read_text(encoding="utf-8")
    block = (TOOLS / "phase3_schemas_block.txt").read_text(encoding="utf-8")
    outside = re.sub(re.escape(SCHEMA_START) + r".*?" + re.escape(SCHEMA_END), "", text, flags=re.S)
    for name in ("class LogEvent", "class Alert"):
        if name in outside:
            sys.exit(f"STOP: {name} already exists in schemas.py outside the Phase 3 markers. "
                     "Send me the file so we can merge by hand.")
    new, how = _replace_or_append(text, SCHEMA_START, SCHEMA_END, block)
    if new != text:
        path.write_text(new, encoding="utf-8")
    return f"{how:9s} {path.relative_to(ROOT)} (LogEvent, Alert)"


def patch_doc(rel: str, section: str) -> str:
    path = ROOT / rel
    src = TOOLS / "phase3_docs" / f"{section}.md"
    block = src.read_text(encoding="utf-8")
    start, end = f"<!-- phase3:{section}:start -->", f"<!-- phase3:{section}:end -->"
    block = f"{start}\n{block.strip()}\n{end}"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    new, how = _replace_or_append(text, start, end, block)
    if new != text:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(new, encoding="utf-8")
    return f"{how:9s} {rel} [{section}]"


def main() -> None:
    print(patch_schemas())
    for rel, section in [("docs/DATA_AND_ASSUMPTIONS.md", "logsim"),
                         ("docs/ARCHITECTURE.md", "architecture"),
                         ("README.md", "readme")]:
        if (TOOLS / "phase3_docs" / f"{section}.md").exists():
            print(patch_doc(rel, section))


if __name__ == "__main__":
    main()
