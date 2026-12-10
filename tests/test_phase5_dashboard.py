"""Phase 5: the dashboard module imports and its data helpers work. (Needs streamlit + plotly installed.)"""
import pytest

pytest.importorskip("streamlit")
pytest.importorskip("plotly")

from src.evaluate import demo
from src.evaluate.context import build_context


def test_dashboard_module_imports():
    import app.dashboard as d
    assert d.PAGES == list(d.PAGE_FUNCS)
    assert callable(d.main)


@pytest.fixture(scope="module")
def ctx():
    return build_context()


def test_inbox_lists_every_fixture(ctx):
    rows = demo.inbox_rows(ctx)
    assert len(rows) == len(ctx.fixtures) >= 12
    assert any(r["QR found"] == "yes" for r in rows)


def test_replay_is_deterministic_and_defanged(ctx):
    a, b = demo.run_replay(ctx, "msg-001"), demo.run_replay(ctx, "msg-001")
    assert a["incident"] is not None and a["incidents_after"] == 1
    assert a["alerts_before"] >= 2
    assert a["incident"]["alerts"] == b["incident"]["alerts"]
    flat = repr(a["stages"])
    assert "http://" not in flat and "https://" not in flat


def test_evidence_view_never_raises(ctx):
    for inc in ctx.result["incidents"]:
        v = demo.evidence_view(inc)
        assert set(v) == {"scalars", "pairs", "components", "other"}
