"""Replace the Phase 2 sections already appended to README.md and the two docs with the updated text.
Run from the repo root:  python tools/refresh_phase2_docs.py
Only the text between <!-- phase2:begin --> and <!-- phase2:end --> is replaced. Everything else is untouched."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = Path(__file__).resolve().parent / "phase2_docs"
PAIRS = [("README.md", "README_phase2.md"), ("docs/ARCHITECTURE.md", "ARCHITECTURE_phase2.md"),
         ("docs/DATA_AND_ASSUMPTIONS.md", "DATA_phase2.md")]
pat = re.compile(r"<!-- phase2:begin -->.*?<!-- phase2:end -->", re.S)

for target, src in PAIRS:
    t = ROOT / target
    new = pat.search((DOCS / src).read_text()).group(0)
    if not t.exists():
        print(f"! {target} not found"); continue
    txt = t.read_text()
    if not pat.search(txt):
        t.write_text(txt.rstrip("\n") + "\n\n" + new + "\n"); print(f"+ {target}: section added")
    else:
        t.write_text(pat.sub(lambda m: new, txt, count=1)); print(f"~ {target}: section refreshed")
