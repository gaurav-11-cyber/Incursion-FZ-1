"""Wording model for Devanagari (Hindi and Marathi) messages.

Separate from the English TF-IDF model, so English scores do not change.
Character n-grams inside word boundaries keep vowel signs (matras) attached.
The model trains in memory in well under a second, so no model file is needed.

Run: python -m src.classify.multilingual
"""
from __future__ import annotations

import json
import re
import unicodedata
from functools import lru_cache
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from .multilingual_samples import HELDOUT, TRAIN

SEED = 2027
THRESHOLD = 0.5
MIN_DEVANAGARI_SHARE = 0.3
FIXTURE_DIR = Path(__file__).resolve().parents[2] / "data" / "fixtures" / "multilingual"
_URL_RE = re.compile(r"(?i)\b(?:https?|hxxps?)://\S+|\bwww\.\S+")


def _strip_urls(text: str) -> str:
    """Links are scored by the URL model, so the wording model ignores them."""
    return _URL_RE.sub(" ", text or "")


def _normalize(text: str) -> str:
    return unicodedata.normalize("NFC", _strip_urls(text)).lower()


def devanagari_share(text: str) -> float:
    """Share of letters and vowel signs that are Devanagari."""
    chars = [c for c in _strip_urls(text) if unicodedata.category(c)[0] in ("L", "M")]
    if not chars:
        return 0.0
    return sum("ऀ" <= c <= "ॿ" for c in chars) / len(chars)


def is_devanagari(text: str) -> bool:
    return devanagari_share(text) >= MIN_DEVANAGARI_SHARE


def _rows(split: dict) -> list[tuple[str, int, str]]:
    return [(text, int(kind == "phish"), lang)
            for lang, kinds in split.items()
            for kind, texts in kinds.items()
            for text in texts]


@lru_cache(maxsize=1)
def get_model() -> Pipeline:
    rows = _rows(TRAIN)
    model = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5),
                                  preprocessor=_normalize, sublinear_tf=True)),
        ("clf", LogisticRegression(C=10.0, max_iter=1000, random_state=SEED)),
    ])
    model.fit([r[0] for r in rows], [r[1] for r in rows])
    return model


def score_text(text: str) -> float:
    """Probability that Devanagari wording looks like phishing."""
    return float(get_model().predict_proba([text])[0, 1])


def word_contributions(text: str, top: int = 5) -> list[tuple[str, float]]:
    """Words that push the score towards phishing, strongest first."""
    model = get_model()
    vectorizer, clf = model.named_steps["tfidf"], model.named_steps["clf"]
    weights = vectorizer.transform([text]).multiply(clf.coef_[0]).tocsr()
    per_ngram = dict(zip(weights.indices.tolist(), weights.data.tolist()))
    analyze = vectorizer.build_analyzer()
    text = _strip_urls(text)
    words = list(dict.fromkeys(text.split()))
    grams = {w: analyze(w) for w in words}
    seen: dict[str, int] = {}
    for word in text.split():
        for gram in grams[word]:
            seen[gram] = seen.get(gram, 0) + 1
    result = []
    for word in words:
        total = sum(per_ngram.get(vectorizer.vocabulary_.get(g), 0.0) / seen[g]
                    for g in grams[word])
        if total > 0:
            result.append((word.strip("।.,!?:;"), round(total, 4)))
    return sorted(result, key=lambda item: -item[1])[:top]


def evaluate() -> dict:
    """Held-out results per language."""
    out = {"note": "Small synthetic set written by the team; treat as optimistic.",
           "threshold": THRESHOLD,
           "train_size": len(_rows(TRAIN)), "languages": {}}
    for lang in HELDOUT:
        rows = [r for r in _rows(HELDOUT) if r[2] == lang]
        flags = [(score_text(t) >= THRESHOLD, bool(y)) for t, y, _ in rows]
        tp = sum(p and y for p, y in flags)
        fp = sum(p and not y for p, y in flags)
        fn = sum(y and not p for p, y in flags)
        tn = sum(not p and not y for p, y in flags)
        out["languages"][lang] = {
            "n": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0,
            "recall": round(tp / (tp + fn), 4) if tp + fn else 0.0,
            "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        }
    return out


def compare_fixtures(folder: Path = FIXTURE_DIR) -> list[dict]:
    """Final score of each Hindi/Marathi fixture with the English wording model and with this one."""
    from src.ingest import ingest_file
    from src.ingest.pipeline import message_files

    from .scoring import LinkScorer

    scorer = LinkScorer()
    rows = []
    for path in message_files(folder):
        parsed, links = ingest_file(path)
        msg = parsed.message
        text = f"{msg.subject} {msg.body_text}".strip()
        english = float(scorer.text_model.predict_proba([text])[0, 1])
        scores = scorer.score_message(parsed, links)
        best = max(scores, key=lambda s: s.final_score) if scores else None
        before = scorer.w * best.url_score + (1 - scorer.w) * english if best else None
        rows.append({
            "msg_id": msg.id, "label": msg.label,
            "url_score": best.url_score if best else None,
            "text_score_english_model": round(english, 4),
            "text_score_devanagari_model": round(score_text(text), 4),
            "final_before": None if before is None else round(before, 4),
            "final_after": best.final_score if best else None,
            "flagged_before": before is not None and before >= scorer.threshold,
            "flagged_after": best is not None and best.final_score >= scorer.threshold,
        })
    return rows


def main() -> None:
    result = evaluate()
    if FIXTURE_DIR.is_dir():
        result["fixtures"] = compare_fixtures()
    path = Path(__file__).resolve().parents[2] / "reports" / "phase6_multilingual.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    print("saved", path)


if __name__ == "__main__":
    main()
