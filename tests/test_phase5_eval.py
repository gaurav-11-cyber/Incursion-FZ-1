"""Phase 5: make eval produces every required number, offline, and the helpers behave."""
import socket

import pytest

from src.evaluate.core import REQUIRED_KEYS, missing_required, run_eval
from src.evaluate.metrics import confusion_metrics, quantile, summarize_ms
from src.evaluate.report import render_markdown, render_table
from src.evaluate.safe import defang_text, refang_for_scoring


def test_confusion_metrics_formulas():
    m = confusion_metrics([1, 1, 1, 0, 0, 0, 0], [1, 1, 0, 1, 0, 0, 0])
    assert m["confusion_matrix"] == {"tp": 2, "fp": 1, "tn": 3, "fn": 1}
    assert m["precision"] == round(2 / 3, 4)
    assert m["recall"] == round(2 / 3, 4)
    assert m["false_positive_rate"] == round(1 / 4, 4)
    assert m["class_balance"]["phish"] == 3


def test_undefined_ratio_is_none_not_zero():
    m = confusion_metrics([0, 0], [0, 0])
    assert m["precision"] is None and m["recall"] is None and m["false_positive_rate"] == 0.0


def test_latency_summary():
    s = summarize_ms([1, 2, 3, 4, 100])
    assert s["median"] == 3 and s["p95"] == 100 and s["n"] == 5
    assert quantile([5], 0.95) == 5


def test_defang_text_is_safe_and_idempotent():
    s = "see http://paytm-verify-login.example/a?id=1 from 203.0.113.9 via archive@mailbox-relay.example"
    d = defang_text(s)
    assert "http://" not in d and "203.0.113.9" not in d and "relay.example" not in d
    assert "hxxp://" in d and "203[.]0[.]113[.]9" in d
    assert defang_text(d) == d
    assert refang_for_scoring("hxxp://a[.]example/x") == "http://a.example/x"


@pytest.fixture(scope="module")
def summary():
    return run_eval(runs=1)


def test_every_required_key_present(summary):
    assert missing_required(summary) == [], missing_required(summary)
    assert len(REQUIRED_KEYS) >= 20


def test_silo_scanner_misses_qr_phish(summary):
    fx = summary["classification"]["fixtures"]
    assert fx["qr_phish_total"] >= 1
    assert fx["qr_phish_missed_by_silo"]["count"] >= 1
    assert (fx["baselines"]["silo_scanner"]["recall"] or 0) < (fx["baselines"]["full_pipeline"]["recall"] or 0)


def test_reports_render_and_never_contain_live_links(summary):
    for text in (render_table(summary), render_markdown(summary)):
        assert "http://" not in text and "https://" not in text


def test_eval_makes_no_network_connection(monkeypatch):
    real_connect = socket.socket.connect

    def guard(self, addr, *a, **k):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            raise AssertionError("network connection attempted during evaluation")
        return real_connect(self, addr, *a, **k)

    monkeypatch.setattr(socket.socket, "connect", guard)
    run_eval(runs=1)
