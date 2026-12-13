"""Phase 6 bonus 2: 'why was this flagged' and 'why joined' explanations."""
import importlib.util
import sys
from pathlib import Path
from unittest.mock import MagicMock

import numpy as np
import pytest

from src.classify.features import MODEL_FEATURES
from src.evaluate import demo, explain
from src.evaluate.context import build_context

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def ctx():
    return build_context()


@pytest.fixture(scope="module")
def records(ctx):
    return list(ctx.fixtures) + demo.multilingual_records(ctx)


def test_groups_cover_every_model_feature_once():
    grouped = [f for g in explain.GROUPS.values() for f in g]
    assert sorted(grouped) == sorted(MODEL_FEATURES)


def test_recomputed_score_matches_stored_score_for_every_link(records, ctx):
    n = 0
    for f in records:
        got = explain.explain_message(ctx, f)
        assert len(got) == len(f.scores)
        for e in got:
            assert e["matches_stored_score"], (f.msg_id, e["link"], e["final_score"])
            n += 1
    assert n >= 12


def test_steps_are_complete_and_defanged(records, ctx):
    for f in records:
        for e in explain.explain_message(ctx, f):
            names = [s["step"] for s in e["steps"]]
            assert names[0].startswith("Link-model score") and names[-1] == "Decision threshold"
            blob = repr(e)
            assert "http://" not in blob and "https://" not in blob
            assert e["flagged"] == (e["final_score"] >= e["threshold"])


def test_shortener_and_devanagari_cases(ctx, records):
    short = explain.explain_message(ctx, ctx.by_id["msg-008"])
    assert any(s["step"] == "Shortener uplift" for e in short for s in e["steps"])
    assert any(e["scored_destination"] for e in short)
    by_id = {f.msg_id: f for f in records}
    hindi = explain.explain_message(ctx, by_id["msg-101"])[0]
    assert "Devanagari" in hindi["wording_model"] and hindi["wording_words"]


def test_what_if_rows_are_consistent(ctx):
    link = next(l for l in ctx.by_id["msg-001"].links if l.source == "qr_image")
    e = explain.explain_link(ctx.scorer, link, "verify your account")
    fam = e["families"]
    assert {r["family"] for r in fam["rows"]} == set(explain.GROUPS)
    for r in fam["rows"]:
        assert 0.0 <= r["score_if_removed"] <= 1.0 and 0.0 <= r["score_on_its_own"] <= 1.0
        assert abs(r["drop_if_removed"] - (fam["full_model_score"] - r["score_if_removed"])) < 2e-4


def test_what_if_is_marked_unreliable_when_typical_link_looks_risky():
    class Always:
        def predict_proba(self, X):
            return np.tile([0.1, 0.9], (len(X), 1))
    fam = explain.group_effects(MagicMock(url_model=Always()), "https://news.example/a/b")
    assert fam["reliable"] is False and fam["typical_link_score"] >= 0.5


def test_join_story_numbers_match_the_stored_scores(ctx):
    assert ctx.result["incidents"]
    for inc in ctx.result["incidents"]:
        story = explain.join_story(inc, ctx.cfg)
        assert story["all_consistent"] and story["pairs"]
        flat = " ".join(l for p in story["pairs"] for l in p["lines"])
        assert "joining threshold" in flat and "http://" not in flat


def test_every_message_outside_an_incident_gets_a_reason(ctx):
    joined = set()
    for inc in ctx.result["incidents"]:
        joined |= set((inc.get("evidence") or {}).get("msg_ids") or [])
    for mid in ctx.by_id:
        if mid not in joined:
            lines = explain.why_not_joined(ctx, mid)
            assert lines and all(("joined" in l or "separate" in l) for l in lines)


def _load_dashboard_with_fake_streamlit(monkeypatch):
    st = MagicMock()
    st.cache_resource = lambda *a, **k: (lambda fn: fn)
    st.button.return_value = False
    st.columns = lambda n: [st] * (n if isinstance(n, int) else len(n))
    for name in ("streamlit", "plotly", "plotly.express", "plotly.graph_objects"):
        monkeypatch.setitem(sys.modules, name, st if name == "streamlit" else MagicMock())
    spec = importlib.util.spec_from_file_location("dashboard_headless", ROOT / "app" / "dashboard.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, st


def test_email_and_incident_pages_render_headless(ctx, records, monkeypatch):
    mod, st = _load_dashboard_with_fake_streamlit(monkeypatch)
    for f in records:
        st.selectbox.return_value = f.msg_id
        mod.page_email(ctx)
    opts = demo.incident_options(ctx)
    for choice in opts:
        st.selectbox.return_value = choice
        mod.page_incident(ctx)


def test_what_if_chart_branch_renders_when_reliable(ctx, records, monkeypatch):
    real = explain.group_effects

    def reliable(scorer, url):
        out = real(scorer, url)
        out["reliable"] = True
        return out

    monkeypatch.setattr(explain, "group_effects", reliable)
    mod, st = _load_dashboard_with_fake_streamlit(monkeypatch)
    st.selectbox.return_value = "msg-001"
    mod.page_email(ctx)
    assert st.plotly_chart.called
