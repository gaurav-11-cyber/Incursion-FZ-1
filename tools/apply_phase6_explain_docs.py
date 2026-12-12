"""Add the 'why was this flagged' notes to README and docs. Safe to run more than once."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BEGIN, END = "<!-- phase6c:begin -->", "<!-- phase6c:end -->"

README = """## Bonus: why was this flagged?

On **Email analysis**, every scored link has an expander that shows how its score was built (link-model score,
shortener uplift, wording score, weights, threshold), the plain-English reasons, the words that raised the wording
score, and a what-if table that resets each family of link features to a typical safe link. For messages that were
not joined into an incident it says why not. On **Incident view**, "Why were these alerts joined?" writes out the
identity, time and trail evidence with the exact arithmetic."""

DATA = """## Explanation view (Phase 6)

- Code: `src/evaluate/explain.py`. It recomputes each score from the stored models and the tests check it equals the
  score the pipeline produced. It never opens a link; all links and IPs are defanged.
- What-if method: the link model is a black box, so each family of features (domain shape, brand words, top-level
  domain, hidden-host tricks, login words, path and query, overall length) is reset to the median of 400 generated
  ordinary links the model scores as safe. We report how far the score falls without that family and the score the
  family reaches on its own. Features that overlap can each show a small drop while being strong together.
- The what-if table is hidden automatically when a typical safe link would itself score as risky (score of 0.5 or
  more), because the comparison would be meaningless.
- This is an explanation of the model's behaviour, not a causal proof. The wording model was trained on a small
  synthetic corpus, and the link model sees only the link text."""

ARCH = """## Explanation layer (Phase 6)

`src/evaluate/explain.py` sits beside `demo.py`. It reads the scorer, the correlation config and the stored incident
evidence and returns plain dictionaries for the dashboard. No shared data shape changed."""


def put(path: Path, body: str) -> None:
    text = path.read_text(encoding="utf-8")
    block = f"{BEGIN}\n{body}\n{END}"
    if BEGIN in text and END in text:
        head, rest = text.split(BEGIN, 1)
        text = head + block + rest.split(END, 1)[1]
    else:
        text = text.rstrip("\n") + "\n\n" + block + "\n"
    path.write_text(text, encoding="utf-8")
    print("updated", path.relative_to(ROOT))


if __name__ == "__main__":
    put(ROOT / "README.md", README)
    put(ROOT / "docs" / "DATA_AND_ASSUMPTIONS.md", DATA)
    put(ROOT / "docs" / "ARCHITECTURE.md", ARCH)
