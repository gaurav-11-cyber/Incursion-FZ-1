"""Add or refresh the Phase 6 blocks in README and docs. Safe to run more than once."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BEGIN, END = "<!-- phase6:begin -->", "<!-- phase6:end -->"

README = """## Bonus: Hindi and Marathi messages

Devanagari wording is scored by a separate small model (character n-grams plus logistic regression).
English scoring is unchanged. Samples are in `src/classify/multilingual_samples.py` and four QR fixtures
are in `data/fixtures/multilingual/`.

```
python scripts/make_multilingual_fixtures.py
python -m src.classify.multilingual
```

On 12 held-out messages per language (6 phishing, 6 safe), Hindi and Marathi each caught 6 of 6 and wrongly
flagged 1 of 6. The set is tiny, synthetic and written by the same team, so this is optimistic."""

DATA = """## Hindi and Marathi samples (Phase 6)

- Source: written by the team. No real messages, brands, people or numbers.
- Training: 56 messages (14 phishing and 14 safe per language). Held out: 24 messages (12 per language),
  never used for fitting.
- Fixtures: msg-101 to msg-104, reserved domains only. They are not part of the 12-fixture metrics.
- Routing: a message is treated as Devanagari when at least 30% of its letters and vowel signs (links
  ignored) are Devanagari. Romanised Hindi or Marathi goes to the English model and is not covered.

Limits:
- The wording score is a fixed share of the final score, so it cannot rescue a link the URL model scores low
  (fixture msg-102 is missed).
- The decision threshold was chosen with English wording scores, not Devanagari ones.
- The URL model flags some harmless links with paths (fixture msg-103 is a false positive). Its benign
  training links were built from domain names plus generic paths."""

ARCH = """## Wording models (Phase 6)

`LinkScorer.score_url_text` picks the wording model by script: Devanagari text goes to
`src/classify/multilingual.py` (trained in memory from its sample file), all other text to the English
TF-IDF model. Both feed the same `w x URL + (1 - w) x text` score (w is stored in `models/classifier_meta.json`), so no shared data shape changed."""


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
