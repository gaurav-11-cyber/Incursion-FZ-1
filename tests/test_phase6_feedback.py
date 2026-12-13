"""Phase 6 bonus 3: analyst feedback, refit, before/after. Uses a small SYNTHETIC base model built in a temp folder,
so the tests need no raw data and never touch the real models/ or data/feedback/."""
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import numpy as np
import pytest

from src.classify import settings as CS
from src.classify.metrics import pick_threshold
from src.classify.scoring import LinkScorer
from src.common.config import EMAILS_DIR
from src.feedback import cache as C
from src.feedback import compare, retrain as R, settings as FS, store
from src.feedback.__main__ import run_retrain_and_compare
from src.ingest import ingest_file

ROOT = Path(__file__).resolve().parents[1]


def _link(msg, source="qr_image"):
    parsed, links = ingest_file(EMAILS_DIR / f"{msg}.json")
    return parsed, next(l for l in links if l.source == source)


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    from src.classify import train
    root = tmp_path_factory.mktemp("fb")
    models, reports = root / "models", root / "reports"
    train.main(["--synthetic", "--synthetic-size", "2000", "--models-dir", str(models),
                "--reports-dir", str(reports), "--skip-uci"])
    arrays = C.build_synthetic(2000, 42)
    cache_path = C.save(arrays, root / "cache.npz")
    return SimpleNamespace(root=root, models=models, reports=reports, cache_path=cache_path, cache=C.load(cache_path))


def _rows(*items):
    return [{"id": store.record_id(t), "msg_id": m, "target": t, "link_defanged": t, "verdict": v}
            for m, t, v in items]


def _hash_dir(path: Path) -> dict:
    return {p.name: hashlib.sha1(p.read_bytes()).hexdigest() for p in sorted(Path(path).glob("*")) if p.is_file()}


def test_cache_reproduces_the_training_report_and_holds_no_urls(world):
    chk = R.verify_against_report(world.cache, world.models, world.reports)
    assert chk["matches"], chk
    assert world.cache["X_test"].dtype == np.float64
    assert world.cache["test_groups"].dtype.kind == "U" and len(world.cache["test_groups"]) > 0
    assert not any(v.dtype.kind in "OS" for v in world.cache.values())


def test_store_add_dedupe_reset(tmp_path):
    fb, models, report = tmp_path / "f.jsonl", tmp_path / "m", tmp_path / "r.json"
    models.mkdir(); report.write_text("{}")
    _, link = _link("msg-002")
    store.add(link, "phish", path=fb)
    store.add(link, "safe", path=fb)  # a later decision replaces the earlier one
    rows = store.load(fb)
    assert len(rows) == 1 and rows[0]["verdict"] == "safe" and "http://" not in rows[0]["link_defanged"]
    store.reset(fb, models, report)
    assert not fb.exists() and not models.exists() and not report.exists()


def test_store_refuses_non_web_links_bad_verdicts_and_test_domains(tmp_path):
    fb = tmp_path / "f.jsonl"
    parsed, links = ingest_file(EMAILS_DIR / "msg-007.json")
    with pytest.raises(ValueError):
        store.add(links[0], "phish", path=fb)
    _, link = _link("msg-002")
    with pytest.raises(ValueError):
        store.add(link, "maybe", path=fb)
    with pytest.raises(ValueError, match="held-out"):
        store.add(link, "phish", path=fb, test_groups={store.group_hash(link.raw_value)})
    assert store.load(fb) == []


def test_shortener_feedback_is_stored_against_the_resolved_destination(tmp_path):
    _, link = _link("msg-008")
    assert link.is_shortener and link.resolved_url
    rec = store.add(link, "phish", path=tmp_path / "f.jsonl")
    assert rec["target"] == link.resolved_url


def test_demo_feedback_file_is_consistent(tmp_path):
    rows = store.load_demo(path=tmp_path / "w.jsonl")
    assert len(rows) == 3
    for r in rows:
        assert r["id"] == store.record_id(r["target"]) and r["verdict"] in store.VERDICTS
    assert store.load(tmp_path / "w.jsonl") == rows


def test_retrain_moves_the_labelled_link_and_leaves_base_models_alone(world, no_network):
    target = "https://docs.example/handbook.pdf"
    rows = _rows(("msg-011", target, "phish"))
    out = world.root / "fbmodels"
    before_hash = _hash_dir(world.models)
    base = LinkScorer(world.models)
    info = R.retrain(rows, world.cache, world.models, out)
    fb = LinkScorer(out)
    assert fb.url_score(target)[0] > base.url_score(target)[0]
    assert fb.url_score(target)[0] >= fb.meta["url_threshold"]
    assert _hash_dir(world.models) == before_hash
    assert info["meta"]["feedback"]["n_feedback"] == 1
    assert not no_network


def test_thresholds_are_chosen_on_validation_only(world):
    rows = _rows(("msg-011", "https://docs.example/handbook.pdf", "safe"))
    out = world.root / "fbmodels2"
    R.retrain(rows, world.cache, world.models, out)
    meta = json.loads((out / "classifier_meta.json").read_text())
    import joblib
    model = joblib.load(out / "url_model.joblib")
    p_val = model.predict_proba(world.cache["X_val"])[:, 1]
    assert meta["url_threshold"] == pytest.approx(pick_threshold(world.cache["y_val"], p_val, CS.FPR_CAP))


def test_refit_trains_on_train_plus_feedback_only(world, monkeypatch):
    seen = {}
    real = R.fit_weighted

    def spy(family, X, y, sw, seed):
        seen.update(n=len(X), sw=np.asarray(sw))
        return real(family, X, y, sw, seed)

    monkeypatch.setattr(R, "fit_weighted", spy)
    rows = _rows(("msg-011", "https://docs.example/handbook.pdf", "safe"), ("msg-002", "http://x-verify.example/a", "phish"))
    R.retrain(rows, world.cache, world.models, world.root / "fbmodels3", weight=7)
    assert seen["n"] == len(world.cache["y_train"]) + 2
    assert list(seen["sw"][-2:]) == [7.0, 7.0] and seen["sw"][:-2].max() == 1.0


def test_retrain_is_deterministic(world):
    rows = _rows(("msg-002", "http://sbi-kyc-update.example/verify?u=042", "phish"))
    R.retrain(rows, world.cache, world.models, world.root / "d1")
    R.retrain(rows, world.cache, world.models, world.root / "d2")
    a, b = LinkScorer(world.root / "d1"), LinkScorer(world.root / "d2")
    for u in ("http://sbi-kyc-update.example/verify?u=042", "https://news.example/a/b", "http://paytm-verify-login.example/a"):
        assert a.url_score(u)[0] == b.url_score(u)[0]
    assert a.meta["final_threshold"] == b.meta["final_threshold"]


def test_retrain_without_feedback_is_refused(world):
    with pytest.raises(ValueError):
        R.retrain([], world.cache, world.models, world.root / "none")


def test_full_loop_report(world):
    records = []
    for msg in ("msg-001", "msg-002", "msg-011"):
        parsed, links = ingest_file(EMAILS_DIR / f"{msg}.json")
        records.append(SimpleNamespace(msg_id=msg, parsed=parsed, links=links, truth=int(msg != "msg-011"), label=""))
    _, link = _link("msg-002")
    fb_file = world.root / "loop.jsonl"
    store.add(link, "phish", path=fb_file)
    rep = run_retrain_and_compare(rows=store.load(fb_file), cache=world.cache, base_dir=world.models,
                                  out_dir=world.root / "loopmodels", report=world.root / "cmp.json",
                                  records=records, reports_dir=world.reports)
    assert rep["cache_check"]["matches"]
    assert set(rep["heldout"]["before"]) == {"url_only", "final"} == set(rep["heldout"]["after"])
    fx = {r["msg_id"]: r for r in rep["fixtures"]["rows"]}
    assert fx["msg-002"]["received_feedback"] and not fx["msg-001"]["received_feedback"]
    assert rep["fixtures"]["fair_subset"]["n"] == 2
    assert rep["stress"]["n"] >= 70 and rep["stress"]["excluded_because_they_received_feedback"] == 0
    assert "Held-out" in compare.render_text(rep)
    assert json.loads((world.root / "cmp.json").read_text())["feedback"]["n"] == 1
    blob = json.dumps(rep)
    assert "http://" not in blob and "https://" not in blob


def test_loop_refuses_a_cache_that_does_not_match_the_report(world):
    bad = dict(world.cache)
    bad["X_test"] = bad["X_test"].copy()
    bad["X_test"][:40] = bad["X_test"][40:80]
    rows = _rows(("msg-002", "http://sbi-kyc-update.example/verify?u=042", "phish"))
    with pytest.raises(RuntimeError, match="does not reproduce"):
        run_retrain_and_compare(rows=rows, cache=bad, base_dir=world.models, out_dir=world.root / "bad",
                                report=world.root / "bad.json", records=[], reports_dir=world.reports)


# ---------------------------------------------------------------- dashboard, headless
def _dashboard(monkeypatch, tmp_path, world):
    st = MagicMock()
    st.cache_resource = lambda *a, **k: (lambda fn: fn)
    st.columns = lambda n: [st] * (n if isinstance(n, int) else len(n))
    st.session_state = {}
    st.button.return_value = False
    for name in ("streamlit", "plotly", "plotly.express", "plotly.graph_objects"):
        monkeypatch.setitem(sys.modules, name, st if name == "streamlit" else MagicMock())
    monkeypatch.setattr(FS, "FEEDBACK_FILE", tmp_path / "fb.jsonl")
    monkeypatch.setattr(FS, "FEEDBACK_MODELS_DIR", tmp_path / "fbm")
    monkeypatch.setattr(FS, "REPORT_FILE", tmp_path / "cmp.json")
    monkeypatch.setattr(FS, "CACHE_FILE", world.cache_path)
    spec = importlib.util.spec_from_file_location("dashboard_fb", ROOT / "app" / "dashboard.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, st


def test_feedback_page_and_buttons_headless(world, monkeypatch, tmp_path):
    from src.evaluate.context import build_context
    mod, st = _dashboard(monkeypatch, tmp_path, world)
    assert "Analyst feedback" in mod.PAGES and mod.PAGES == list(mod.PAGE_FUNCS)
    mod.page_feedback(None)  # nothing saved yet: shows the hint, no crash

    st.button.side_effect = lambda label, **k: label == "Load prepared demo feedback"
    mod.page_feedback(None)
    assert len(store.load(tmp_path / "fb.jsonl")) == 3

    rep = run_retrain_and_compare(rows=store.load(tmp_path / "fb.jsonl"), cache=world.cache, base_dir=world.models,
                                  out_dir=tmp_path / "fbm", report=tmp_path / "cmp.json", records=[],
                                  reports_dir=world.reports)
    st.button.side_effect = lambda label, **k: False
    mod.page_feedback(None)  # renders the saved comparison
    assert rep["heldout"]["n"] > 0

    st.button.side_effect = lambda label, **k: label.startswith("Reject")
    ctx = build_context()
    st.selectbox.return_value = "msg-011"
    mod.page_email(ctx)
    assert any(r["msg_id"] == "msg-011" and r["verdict"] == "safe" for r in store.load(tmp_path / "fb.jsonl"))

    st.button.side_effect = lambda label, **k: label == "Reset feedback and refit model"
    mod.page_feedback(None)
    assert store.load(tmp_path / "fb.jsonl") == [] and not (tmp_path / "cmp.json").exists()
