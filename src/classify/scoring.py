"""Score one extracted link (plus optional message wording) -> LinkScore.

    from src.ingest import ingest_file
    from src.classify.scoring import LinkScorer
    scorer = LinkScorer()                       # loads models/ once
    parsed, links = ingest_file("data/fixtures/emails/x.eml")
    for s in scorer.score_message(parsed, links):
        print(s)

Safety: text only. No network, no DNS, no page fetch. LinkScore.url is the DEFANGED form.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import joblib

from . import multilingual
from . import settings as S
from .features import MODEL_FEATURES, extract_features, feature_vector
from .rules import rank_reasons
from .text_model import text_reasons

try:  # the shared shape lives in src/common/schemas.py (added by tools/apply_phase2.py)
    from src.common.schemas import LinkScore  # type: ignore
except ImportError:  # keeps this module testable before the shared shape is added
    @dataclass
    class LinkScore:  # same fields as the PDF; text_score is None when no message wording was given
        msg_id: str
        url: str
        url_score: float
        text_score: Optional[float]
        final_score: float
        top_reasons: List[str] = field(default_factory=list)


def defang(url: str) -> str:
    """hxxp://host[.]tld/path  (display only)."""
    out = url.replace("http://", "hxxp://").replace("https://", "hxxps://")
    head, sep, tail = out.partition("://")
    if not sep:
        head, tail = "", out
    host, slash, rest = tail.partition("/")
    host = host.replace(".", "[.]")
    return (head + "://" if sep else "") + host + slash + rest


def _g(obj, name, default=None):
    """Read a field from a dataclass, pydantic model or dict."""
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


class LinkScorer:
    def __init__(self, models_dir: Path = S.MODELS_DIR):
        models_dir = Path(models_dir)
        meta_path = models_dir / "classifier_meta.json"
        if not meta_path.exists():
            raise FileNotFoundError(f"{meta_path} not found. Run: python -m src.classify.train")
        self.meta = json.loads(meta_path.read_text())
        import sklearn
        trained_with = self.meta.get("versions", {}).get("sklearn")
        if trained_with and trained_with != sklearn.__version__:
            raise RuntimeError(f"Models were trained with scikit-learn {trained_with} but this Python has "
                               f"{sklearn.__version__}. Activate the same .venv and retrain: python -m src.classify.train")
        self.url_model = joblib.load(models_dir / "url_model.joblib")
        try:
            self.url_model.calibrated_classifiers_[0].estimator.set_params(n_jobs=1)
        except Exception:
            pass
        tp = models_dir / "text_model.joblib"
        self.text_model = joblib.load(tp) if tp.exists() else None
        self.w = float(self.meta["url_weight"])
        self.threshold = float(self.meta["final_threshold"])
        self.uplift = float(self.meta.get("shortener_uplift", S.SHORTENER_UPLIFT))
        self.importances = self.meta.get("feature_importances", {})
        assert list(self.meta["feature_names"]) == MODEL_FEATURES, \
            "Saved model was trained with different features. Retrain: python -m src.classify.train"

    # ---- core ----
    def url_score(self, url: str, is_shortener: bool = False):
        """(score 0..1, feature dict). Shortener use adds a documented uplift on top of the model."""
        x = [feature_vector(url, MODEL_FEATURES, is_shortener=is_shortener)]
        p = float(self.url_model.predict_proba(x)[0, 1])
        if is_shortener:
            p = p + (1 - p) * self.uplift
        return p, extract_features(url, is_shortener=is_shortener)

    def is_flagged(self, final_score: float) -> bool:
        return final_score >= self.threshold

    def score_url_text(self, msg_id: str, url: str, message_text: Optional[str] = None,
                       is_shortener: bool = False, resolved_url: Optional[str] = None,
                       display: Optional[str] = None):
        # A shortener hides the destination: score the mock-resolved destination when we have one,
        # and still count "uses a shortener" as a risk feature.
        target = resolved_url if (is_shortener and resolved_url) else url
        u_score, feats = self.url_score(target, is_shortener=is_shortener)
        reasons = rank_reasons(feats, self.importances, k=S.TOP_K_REASONS)
        if is_shortener:  # not a model feature, so always list it explicitly
            reasons = ["uses a URL shortener"] + [r for r in reasons if r != "uses a URL shortener"][:S.TOP_K_REASONS - 1]

        t_score = None
        devanagari = bool(message_text) and multilingual.is_devanagari(message_text)
        if message_text and message_text.strip() and (devanagari or self.text_model is not None):
            if devanagari:  # Hindi / Marathi wording has its own model
                t_score = multilingual.score_text(message_text)
            else:
                t_score = float(self.text_model.predict_proba([message_text])[0, 1])
            final = self.w * u_score + (1 - self.w) * t_score
            if t_score >= 0.5:
                if devanagari:
                    words = [w for w, _ in multilingual.word_contributions(message_text, top=2)]
                else:
                    words = text_reasons(self.text_model, message_text, k=2)
                if words:
                    reasons = (reasons + ["alarming wording: " + ", ".join(words)])[:S.TOP_K_REASONS + 1]
        else:
            final = u_score
        return LinkScore(msg_id=msg_id, url=display or defang(url), url_score=round(u_score, 4),
                         text_score=None if t_score is None else round(t_score, 4),
                         final_score=round(float(final), 4), top_reasons=reasons)

    # ---- Phase 1 glue ----
    def score_link(self, link, message_text: Optional[str] = None):
        """Score one ExtractedLink. Returns None unless payload_type is 'url' (or missing)."""
        ptype = _g(link, "payload_type", "url") or "url"
        if ptype != "url":
            return None
        raw = _g(link, "raw_value", "")
        return self.score_url_text(
            msg_id=_g(link, "msg_id", ""), url=raw, message_text=message_text,
            is_shortener=bool(_g(link, "is_shortener", False)), resolved_url=_g(link, "resolved_url"),
            display=_g(link, "defanged") or None)

    def score_message(self, message, links) -> list:
        """Score every URL link of one message. Wording = subject + body_text of the Message."""
        message = _g(message, "message", message)  # Phase 1 ParsedEmail wraps the Message in .message
        text = " ".join(str(_g(message, k, "") or "") for k in ("subject", "body_text")).strip()
        out, seen = [], set()
        for l in links:
            key = (_g(l, "raw_value", ""), _g(l, "resolved_url"))
            if key in seen:  # same link found twice (plain text + html href): score it once
                continue
            seen.add(key)
            s = self.score_link(l, text)
            if s is not None:
                out.append(s)
        return out
