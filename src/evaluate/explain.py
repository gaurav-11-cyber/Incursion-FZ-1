"""Plain-language explanations: why a link was flagged, why alerts were joined (or not).

No Streamlit import, so it is unit-testable. Nothing here opens a URL; every string that can hold a
link, host or IP goes through defang_text. Scores are risk indicators for analyst review, not proof.

Link explanation method ("what if"): the link model is a black box, so for each family of features
(domain shape, brand words, TLD, hidden-host tricks, login words, path/query shape, overall length) we
(a) reset that family to the values of a typical ordinary link and see how far the score FALLS, and
(b) keep ONLY that family and reset everything else, to see the score it reaches ON ITS OWN. Both use the
real model. The typical link is the median of 400 generated ordinary links (fixed seed, no raw data needed).
"""
from __future__ import annotations

import math
import random
from functools import lru_cache

from src.classify import multilingual
from src.classify.features import FEATURE_NAMES, MODEL_FEATURES, extract_features, feature_vector
from src.classify.rules import rank_reasons
from src.classify.scoring import defang
from src.classify.text_model import text_reasons

from .safe import defang_text as safe

GROUPS = {
    "Domain name shape": ["host_length", "num_dots_host", "num_hyphens_host", "num_digits_host", "digit_ratio_host",
                          "entropy_host", "longest_label_len", "subdomain_depth"],
    "Brand words": ["brand_in_subdomain", "brand_in_domain_unofficial", "brand_in_path_unofficial", "brand_lookalike"],
    "Top-level domain and hosting": ["tld_suspicious", "tld_cc", "tld_in_subdomain", "is_free_hosting"],
    "Hidden-host tricks": ["has_at", "has_ip_host", "has_punycode", "has_non_ascii", "homoglyph_digits", "has_port"],
    "Login / verify words": ["suspicious_words_host", "suspicious_words_path"],
    "Path and query shape": ["path_length", "query_length", "path_segments", "entropy_path", "num_query_params",
                             "double_slash_in_path", "pct_encoded_count", "file_ext_script", "has_redirect_param"],
    "Overall length and characters": ["url_length", "num_dots_url", "num_hyphens_url", "num_digits_url",
                                      "num_underscores"],
}
LABELS = {
    "host_length": "domain length", "num_dots_host": "dots in domain", "num_hyphens_host": "hyphens in domain",
    "num_digits_host": "digits in domain", "digit_ratio_host": "share of digits in domain",
    "entropy_host": "randomness of domain", "longest_label_len": "longest domain part",
    "subdomain_depth": "subdomain depth", "brand_in_subdomain": "brand word in subdomain",
    "brand_in_domain_unofficial": "brand inside an unofficial domain", "brand_in_path_unofficial": "brand in path",
    "brand_lookalike": "lookalike brand spelling", "tld_suspicious": "suspicious TLD", "tld_cc": "country TLD",
    "tld_in_subdomain": "fake TLD in subdomain", "is_free_hosting": "free hosting", "has_at": "'@' in link",
    "has_ip_host": "IP address as host", "has_punycode": "punycode", "has_non_ascii": "non-ASCII characters",
    "homoglyph_digits": "digits used as letters", "has_port": "non-standard port",
    "suspicious_words_host": "login-style words in domain", "suspicious_words_path": "login-style words in path",
    "path_length": "path length", "query_length": "query length", "path_segments": "path segments",
    "entropy_path": "randomness of path", "num_query_params": "query parameters",
    "double_slash_in_path": "double slash in path", "pct_encoded_count": "percent-encoded characters",
    "file_ext_script": "script file ending", "has_redirect_param": "redirect parameter", "url_length": "link length",
    "num_dots_url": "dots in link", "num_hyphens_url": "hyphens in link", "num_digits_url": "digits in link",
    "num_underscores": "underscores",
}
_PLAIN_GROUP = {"Domain name shape": "domain", "Path and query shape": "path"}


def _check_groups() -> None:
    grouped = [f for g in GROUPS.values() for f in g]
    assert sorted(grouped) == sorted(MODEL_FEATURES), "every model feature must be in exactly one group"


_check_groups()


_REF_CACHE: dict = {}


def reference_vector(scorer) -> list:
    """Median feature vector of ordinary links the model itself scores as safe (score < 0.30).

    400 ordinary links are generated with a fixed seed (no raw data needed). Using only the ones the model
    already scores low gives a 'typical safe link' to compare against. If fewer than 20 of them score low,
    all 400 are used and the what-if table is marked unreliable."""
    import numpy as np
    from src.classify.benign_paths import benign_path
    from src.classify.synthetic import _benign_host

    key = id(scorer.url_model)
    if key not in _REF_CACHE:
        rng = random.Random(2027)
        urls = [f"https://{_benign_host(rng)}{benign_path(rng)}" for _ in range(400)]
        X = np.array([feature_vector(u, MODEL_FEATURES) for u in urls])
        keep = X[scorer.url_model.predict_proba(X)[:, 1] < 0.30]
        _REF_CACHE[key] = [float(v) for v in np.median(keep if len(keep) >= 20 else X, axis=0)]
    return _REF_CACHE[key]


def _p(scorer, vec) -> float:
    return float(scorer.url_model.predict_proba([vec])[0, 1])


def _fmt(v: float) -> str:
    return str(int(v)) if float(v).is_integer() else f"{v:.2f}"


def group_effects(scorer, url: str) -> dict:
    """One row per feature family: what happens to the score if it is removed / if it is all that is left.
    `reliable` is False when the 'typical' link itself scores as risky, which makes the comparison meaningless."""
    x = [float(v) for v in feature_vector(url, MODEL_FEATURES)]
    base = reference_vector(scorer)
    full, typical = _p(scorer, x), _p(scorer, base)
    rows = []
    for name, feats in GROUPS.items():
        idx = [MODEL_FEATURES.index(f) for f in feats]
        removed, only = list(x), list(base)
        for i in idx:
            removed[i] = base[i]
            only[i] = x[i]
        standing = [(LABELS.get(f, f), x[MODEL_FEATURES.index(f)], base[MODEL_FEATURES.index(f)])
                    for f in feats if abs(x[MODEL_FEATURES.index(f)] - base[MODEL_FEATURES.index(f)]) > 1e-9]
        standing.sort(key=lambda t: -abs(t[1] - t[2]))
        rows.append({
            "family": name,
            "score_if_removed": round(_p(scorer, removed), 4),
            "drop_if_removed": round(full - _p(scorer, removed), 4),
            "score_on_its_own": round(_p(scorer, only), 4),
            "stands_out": "; ".join(f"{lab} = {_fmt(v)} (typical {_fmt(b)})" for lab, v, b in standing[:3]) or "nothing unusual",
        })
    rows.sort(key=lambda r: (-r["drop_if_removed"], -r["score_on_its_own"]))
    return {"full_model_score": round(full, 4), "typical_link_score": round(typical, 4),
            "reliable": typical < 0.5,
            "rows": rows}


def explain_link(scorer, link, message_text: str | None) -> dict:
    """Break one LinkScore into its parts. `final` is recomputed here and must equal the stored score."""
    is_short = bool(getattr(link, "is_shortener", False))
    resolved = getattr(link, "resolved_url", None)
    target = resolved if (is_short and resolved) else link.raw_value
    raw_p = _p(scorer, feature_vector(target, MODEL_FEATURES, is_shortener=is_short))
    url_score = raw_p + (1 - raw_p) * scorer.uplift if is_short else raw_p

    text = (message_text or "").strip()
    deva = bool(text) and multilingual.is_devanagari(text)
    text_score, words, model_name = None, [], None
    if text and (deva or scorer.text_model is not None):
        if deva:
            text_score, model_name = multilingual.score_text(text), "Hindi/Marathi wording model (Devanagari)"
            words = [w for w, _ in multilingual.word_contributions(text, top=4)]
        else:
            text_score = float(scorer.text_model.predict_proba([text])[0, 1])
            model_name = "English wording model"
            words = text_reasons(scorer.text_model, text, k=4) if text_score >= 0.5 else []
    final = url_score if text_score is None else scorer.w * url_score + (1 - scorer.w) * text_score

    feats = extract_features(target, is_shortener=is_short)
    reasons = rank_reasons(feats, scorer.importances, k=5)
    if is_short:
        reasons = ["uses a URL shortener"] + [r for r in reasons if r != "uses a URL shortener"][:4]

    steps = [{"step": "Link-model score (link text only)", "value": round(raw_p, 4),
              "note": "How phishing-like the link's shape is. The page is never visited."}]
    if is_short:
        steps.append({"step": "Shortener uplift", "value": round(url_score, 4),
                      "note": f"A shortener hides the destination, so risk is raised: score + (1 - score) x {scorer.uplift:g}."
                              + (" The score is for the destination in the local mock table." if resolved else
                                 " This link is not in the local mock table, so the short link itself is scored.")})
    if text_score is not None:
        steps.append({"step": f"Wording score ({model_name})", "value": round(text_score, 4),
                      "note": "How alarming the message text is (urgency, account threats)."})
        steps.append({"step": "Combined", "value": round(final, 4),
                      "note": f"{scorer.w:.2f} x link score + {1 - scorer.w:.2f} x wording score."})
    else:
        steps.append({"step": "Combined", "value": round(final, 4), "note": "No message wording was available, so the link score is final."})
    margin = final - scorer.threshold
    steps.append({"step": "Decision threshold", "value": round(scorer.threshold, 4),
                  "note": (f"Flagged: {margin:+.3f} above the threshold." if margin >= 0
                           else f"Not flagged: {-margin:.3f} below the threshold.")
                          + " The threshold was fixed on validation data."})
    return {
        "link": link.defanged or safe(link.raw_value),
        "scored_destination": defang(target) if target != link.raw_value else None,
        "final_score": round(final, 4), "threshold": round(float(scorer.threshold), 4), "flagged": final >= scorer.threshold,
        "steps": steps, "reasons": reasons, "wording_words": words, "wording_model": model_name,
        "families": group_effects(scorer, target),
        "caveat": ("The wording score uses a small synthetic training corpus and the link model sees only link text. "
                   "Treat this as a risk indicator for review, not proof."),
    }


def explain_message(ctx, f) -> list:
    """Explanations for every scored link of one message record (a FixtureRecord)."""
    m = f.parsed.message
    text = f"{m.subject} {m.body_text}".strip()
    out = []
    for s in f.scores:
        link = next((l for l in f.links if (l.defanged == s.url) and (l.payload_type or "url") == "url"), None)
        if link is None:
            continue
        e = explain_link(ctx.scorer, link, text)
        e["matches_stored_score"] = abs(e["final_score"] - s.final_score) < 1e-3
        out.append(e)
    return out


# ------------------------------------------------------------------ correlation: why joined / why not
def _gap(hours: float) -> str:
    mins = int(round(hours * 60))
    return f"{mins} min" if mins < 60 else (f"{mins // 60} h {mins % 60:02d} min" if mins % 60 else f"{mins // 60} h")


TRAIL_TEXT = {
    "novel_device": "a device never seen for this user before the email",
    "novel_ip": "an IP address never seen for this user before the email",
    "novel_country": "a country never seen for this user before the email",
    "post_compromise": "post-login actions such as a mailbox forwarding rule or bulk download",
    "multi_event_chain": "several suspicious login events in a row",
    "shared_infra": "the same new IP or device also appears for other users",
    "link_domain_in_trail": "the phishing link's domain appears in the login trail",
}


def _pair_story(p: dict, cfg) -> dict:
    sig = p["trail"]["signals"]
    on = [(k, cfg.trail_weights[k]) for k, v in sig.items() if v]
    total = cfg.w_link * p["link_score"] + cfg.w_time * p["time_score"] + cfg.w_trail * p["trail"]["score"]
    lines = [
        f"{p['msg_id']}: the email's link scored {p['link_score']:.2f} "
        + ("(flagged as risky)." if p["flagged"] else "(below the flag threshold, so this one needed extra support)."),
        f"The login alerts began {_gap(p['dt_h'])} after the email. Closer in time scores higher: "
        f"time score = exp(-{p['dt_h']:.2f} h / {cfg.time_tau_h:g} h) = {p['time_score']:.2f}.",
    ]
    if on:
        lines.append("Shared trail (adds confidence): " + "; ".join(
            f"{TRAIL_TEXT[k]} (+{w:.2f})" for k, w in on)
            + f". Trail score = {p['trail']['score']:.2f} (capped at 1.00).")
    else:
        lines.append("No shared trail evidence was found.")
    lines.append(f"Pair score = {cfg.w_link:g} x {p['link_score']:.2f} (link) + {cfg.w_time:g} x {p['time_score']:.2f} (time) "
                 f"+ {cfg.w_trail:g} x {p['trail']['score']:.2f} (trail) = {total:.2f}, against a joining threshold of "
                 f"{cfg.join_threshold:g}.")
    if p.get("path") == "rescued_by_trail":
        lines.append("Rule used: a link below the flag threshold can still be joined when it is not clearly harmless, "
                     "the login came soon after, and the trail is strong (rescued by trail).")
    return {"msg_id": p["msg_id"], "lines": [safe(x) for x in lines], "recomputed_score": round(total, 4),
            "stored_score": p["score"], "consistent": abs(total - p["score"]) < 2e-3}


def join_story(inc: dict, cfg) -> dict:
    pairs = (inc.get("evidence") or {}).get("pairs") or []
    intro = (f"Same person: every alert in this incident belongs to {safe(inc.get('user'))}. "
             "Identity is the first requirement; without it nothing is joined.")
    stories = [_pair_story(p, cfg) for p in pairs]
    return {"intro": intro, "pairs": stories, "all_consistent": all(s["consistent"] for s in stories),
            "closing": "This is a risk assessment for analyst review, not proof of compromise."}


def why_not_joined(ctx, msg_id: str) -> list:
    """Plain sentences about a message that did NOT become part of an incident."""
    cfg = ctx.cfg
    cands = [c for c in ctx.result.get("candidates", []) if c.get("msg_id") == msg_id]
    if not cands:
        return [f"No login anomaly for this recipient started within {cfg.window_h:g} hours after the email, "
                "so there was nothing to join. The email stays a separate alert."]
    out = []
    for c in cands:
        total = cfg.w_link * c["link_score"] + cfg.w_time * c["time_score"] + cfg.w_trail * c["trail"]["score"]
        base = (f"A login anomaly was found {_gap(c['dt_h'])} after the email: pair score {total:.2f} "
                f"(link {c['link_score']:.2f}, time {c['time_score']:.2f}, trail {c['trail']['score']:.2f}).")
        why = []
        if c["flagged"]:
            if total < cfg.join_threshold:
                why.append(f"the pair score is below the joining threshold of {cfg.join_threshold:g}")
            if c["trail"]["score"] < cfg.min_trail:
                why.append(f"the shared-trail evidence ({c['trail']['score']:.2f}) is below the minimum of {cfg.min_trail:g}, "
                           "so timing alone is not enough")
        else:
            if c["link_score"] < cfg.rescue_link_floor:
                why.append(f"the link looks harmless (score {c['link_score']:.2f}, below {cfg.rescue_link_floor:g})")
            if c["dt_h"] > cfg.rescue_window_h:
                why.append(f"the login came more than {cfg.rescue_window_h:g} h after the email")
            if c["trail"]["score"] < cfg.rescue_trail:
                why.append(f"the trail evidence ({c['trail']['score']:.2f}) is below {cfg.rescue_trail:g}")
            if total < cfg.join_threshold * 0.8:
                why.append("the pair score is too low")
        out.append(safe(base + " Not joined because " + ("; ".join(why) if why else "the joining rules were not all met") + "."))
    return out
