"""One-time, safe-to-repeat patch for Phase 2. Run from the repo root:

    python tools/apply_phase2.py

1. Adds LinkScore to src/common/schemas.py (matching the file's style: pydantic or dataclass).
   It only APPENDS, and does nothing if LinkScore already exists. Existing shapes are untouched.
2. Appends the Phase 2 sections to README.md, docs/ARCHITECTURE.md, docs/DATA_AND_ASSUMPTIONS.md
   (skipped when the marker <!-- phase2:begin --> is already there).
3. Makes sure .gitignore keeps raw data out of git.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = Path(__file__).resolve().parent / "phase2_docs"

PYDANTIC = '''

# ---- Phase 2 (classify output) ----
from typing import List as _List, Optional as _Optional
from pydantic import Field as _Field


class LinkScore(BaseModel):
    msg_id: str
    url: str  # defanged form, for display
    url_score: float
    text_score: _Optional[float] = None  # None when no message wording was given
    final_score: float
    top_reasons: _List[str] = _Field(default_factory=list)
'''

DATACLASS = '''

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
'''


def patch_schemas():
    p = ROOT / "src" / "common" / "schemas.py"
    if not p.exists():
        print(f"! {p} not found. Add LinkScore by hand (fields: msg_id,url,url_score,text_score,final_score,top_reasons).")
        return
    txt = p.read_text()
    if "class LinkScore" in txt:
        print("= schemas.py already has LinkScore (left unchanged)")
        return
    if "BaseModel" in txt:
        block, style = PYDANTIC, "pydantic"
    else:
        block, style = DATACLASS, "dataclass"
    p.write_text(txt.rstrip("\n") + "\n" + block)
    print(f"+ schemas.py: appended LinkScore ({style} style)")


def append_doc(target: Path, section: Path):
    body = section.read_text()
    if target.exists() and "<!-- phase2:begin -->" in target.read_text():
        print(f"= {target.relative_to(ROOT)} already has the Phase 2 section")
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    old = target.read_text() if target.exists() else f"# {target.stem}\n"
    target.write_text(old.rstrip("\n") + "\n" + body)
    print(f"+ {target.relative_to(ROOT)}: appended Phase 2 section")


def patch_gitignore():
    p = ROOT / ".gitignore"
    txt = p.read_text() if p.exists() else ""
    want = ["data/raw/", ".venv/", "__pycache__/", "*.pyc", ".pytest_cache/"]
    missing = [w for w in want if w not in txt.split()]
    if missing:
        p.write_text(txt.rstrip("\n") + "\n" + "\n".join(missing) + "\n")
        print(f"+ .gitignore: added {missing}")
    else:
        print("= .gitignore already fine")


if __name__ == "__main__":
    patch_schemas()
    append_doc(ROOT / "README.md", DOCS / "README_phase2.md")
    append_doc(ROOT / "docs" / "ARCHITECTURE.md", DOCS / "ARCHITECTURE_phase2.md")
    append_doc(ROOT / "docs" / "DATA_AND_ASSUMPTIONS.md", DOCS / "DATA_phase2.md")
    patch_gitignore()
