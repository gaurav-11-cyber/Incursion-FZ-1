"""Phase 2 tests. Run:  pytest tests/test_classify.py -q

Done-when for Phase 2: a link goes in, a score with top reasons comes out, metrics land in reports/.
Everything here uses fake / reserved domains and synthetic data, and blocks all network access.
"""
import json
import socket
from pathlib import Path
from types import SimpleNamespace as NS

import numpy as np
import pytest

from src.classify import settings as S
from src.classify.data import (build_benign_urls, build_url_table, group_split, load_phishtank, load_tranco,
                               load_uci_arff)
from src.classify.features import FEATURE_NAMES, MODEL_FEATURES, extract_features, group_key
from src.classify.metrics import evaluate, pick_threshold
from src.classify.rules import rule_score
from src.classify.synthetic import write_mimic_raw


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Any attempt to open a socket fails the test. Proves Phase 2 never touches the network."""
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)


# ---------- features ----------
def test_feature_names_cover_everything():
    f = extract_features("http://paytm-verify-login.example/a?id=1")
    assert set(f) == set(FEATURE_NAMES)
    assert "is_shortener" in FEATURE_NAMES and "is_shortener" not in MODEL_FEATURES
    assert "label" not in FEATURE_NAMES and "label" not in MODEL_FEATURES  # fixture labels are never a model input


@pytest.mark.parametrize("url,feature", [
    ("http://paytm-verify-login.example/a?id=1", "brand_in_domain_unofficial"),
    ("http://paypal.com.secure-pay.xyz/signin", "tld_in_subdomain"),
    ("http://192.0.2.7/login.php", "has_ip_host"),
    ("http://paypa1-support.top/verify", "brand_lookalike"),
    ("http://xn--pypal-4ve.example/", "has_punycode"),
    ("http://user@evil-host.example/", "has_at"),
    ("http://foo.weebly.com/x", "is_free_hosting"),
])
def test_feature_fires(url, feature):
    assert extract_features(url)[feature] == 1


def test_official_brand_domain_is_not_flagged():
    f = extract_features("https://accounts.google.com/signin")
    assert f["brand_in_subdomain"] == 0 and f["brand_in_domain_unofficial"] == 0
    assert extract_features("https://www.paytm.com/recharge")["brand_in_domain_unofficial"] == 0


def test_garbage_urls_do_not_crash():
    for u in ["", "not a url", "http://", "http://[::1", "ftp://x", "http://a b.example/%zz", "http://x.example:99999/"]:
        assert set(extract_features(u)) == set(FEATURE_NAMES)


def test_shortener_flag_from_list_and_override():
    assert extract_features("https://bit.ly/abc")["is_shortener"] == 1
    assert extract_features("https://example.org/x", is_shortener=True)["is_shortener"] == 1


def test_scheme_and_www_are_not_features():
    a = extract_features("http://shop.example/a")
    b = extract_features("https://www.shop.example/a")
    for k in ("brand_in_subdomain", "suspicious_words_host", "tld_suspicious"):
        assert a[k] == b[k]


# ---------- rule baseline ----------
def test_rule_baseline_separates_obvious_cases():
    bad, why = rule_score("http://paypal.com.secure-pay.xyz/signin")
    good, _ = rule_score("https://www.paytm.com/recharge")
    assert bad > 0.6 > 0.2 > good
    assert why


# ---------- metrics ----------
def test_metrics_and_threshold_use_validation_only():
    y = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    s = np.array([0.1, 0.2, 0.3, 0.6, 0.4, 0.7, 0.8, 0.9])
    e = evaluate(y, s, 0.5)
    assert e["confusion_matrix"] == {"tp": 3, "fp": 1, "tn": 3, "fn": 1}
    assert e["precision"] == pytest.approx(0.75) and e["recall"] == pytest.approx(0.75)
    assert e["false_positive_rate"] == pytest.approx(0.25)
    assert e["class_balance"]["phish"] == 4
    thr = pick_threshold(y, s, fpr_cap=0.0)
    assert evaluate(y, s, thr)["false_positive_rate"] == 0.0


# ---------- data loaders and split ----------
@pytest.fixture(scope="module")
def mimic(tmp_path_factory):
    root = tmp_path_factory.mktemp("raw")
    write_mimic_raw(root, n_phish=600, n_domains=1200, n_uci=200)
    return root


def test_real_format_loaders(mimic):
    ph = load_phishtank(mimic / "phishtank_online-valid.csv")
    tr = load_tranco(mimic / "tranco" / "top-1m.csv")
    X, y = load_uci_arff(mimic / "uci_phishing" / "Training Dataset.arff")
    assert ph and all(u.startswith("http") for u in ph)
    assert tr and all("." in d for d in tr)
    assert X.shape[1] == 30 and set(np.unique(y)) <= {0, 1}


def test_split_has_no_group_leakage(mimic):
    ph = load_phishtank(mimic / "phishtank_online-valid.csv")
    ben = build_benign_urls(load_tranco(mimic / "tranco" / "top-1m.csv"), n=len(ph) * 2)
    table = build_url_table(ph, ben)
    sp = group_split(table)
    g = {k: set(v.group) for k, v in sp.items()}
    assert not (g["train"] & g["val"]) and not (g["train"] & g["test"]) and not (g["val"] & g["test"])
    assert sum(len(v) for v in sp.values()) == len(table)
    assert all(0.4 < v.label.mean() < 0.6 for v in sp.values())


def test_group_key_free_hosting_uses_subdomain():
    assert group_key("http://alice.weebly.com/x") != group_key("http://bob.weebly.com/x")
    assert group_key("http://a.shop.example.co.in/x") == "example.co.in"


# ---------- end to end: train on mimic files, then score ----------
@pytest.fixture(scope="module")
def trained(mimic, tmp_path_factory):
    from src.classify.train import main
    out = tmp_path_factory.mktemp("out")
    main(["--data-root", str(mimic), "--models-dir", str(out / "models"), "--reports-dir", str(out / "reports")])
    return out


def test_training_writes_models_and_reports(trained):
    for p in ["models/url_model.joblib", "models/text_model.joblib", "models/classifier_meta.json",
              "reports/phase2_metrics.json", "reports/phase2_report.md"]:
        assert (trained / p).exists(), p
    m = json.loads((trained / "reports/phase2_metrics.json").read_text())
    ev = m["url_models"][m["meta"]["url_model_family"]]["test"]
    for k in ("precision", "recall", "false_positive_rate", "confusion_matrix", "class_balance"):
        assert k in ev
    assert 0.5 <= m["final_score"]["url_weight"] <= 1.0
    assert m["rule_baseline"]["test"]["pr_auc"] is not None
    # model beats the hand-written rules on PR-AUC (or is at least equal on this easy mimic data)
    assert ev["pr_auc"] >= m["rule_baseline"]["test"]["pr_auc"] - 0.01


def _link(raw, **kw):
    d = dict(msg_id="msg-t", raw_value=raw, defanged=None, is_shortener=False, payload_type="url", resolved_url=None)
    d.update(kw)
    return NS(**d)


def test_link_in_score_and_reasons_out(trained):
    from src.classify.scoring import LinkScorer
    sc = LinkScorer(trained / "models")
    msg = NS(subject="Verify your account", body_text="Your account will be suspended. Scan the QR code to verify now.")
    bad = sc.score_link(_link("http://paytm-verify-login.example/a?id=1"), "Verify your account. Scan the QR code to verify now.")
    good = sc.score_link(_link("https://docs.example.org/guide"), "Hi team, the meeting is moved to 3 pm.")
    assert bad.final_score > 0.8 > 0.2 > good.final_score
    assert bad.top_reasons and 0 <= bad.url_score <= 1 and 0 <= bad.text_score <= 1
    assert "hxxp://" in bad.url and "[.]" in bad.url and "http://" not in bad.url  # defanged display
    assert sc.score_message(msg, [_link("https://docs.example.org/guide")])[0].msg_id == "msg-t"


def test_only_url_payloads_are_scored(trained):
    from src.classify.scoring import LinkScorer
    sc = LinkScorer(trained / "models")
    for t in ("upi", "phone", "wifi", "email", "sms", "other"):
        assert sc.score_link(_link("upi://pay?pa=x@bank", payload_type=t)) is None


def test_shortener_is_risk_and_resolved_host_is_used(trained):
    from src.classify.scoring import LinkScorer
    sc = LinkScorer(trained / "models")
    plain = sc.score_link(_link("https://bit.ly/abc123", is_shortener=True))
    resolved = sc.score_link(_link("https://bit.ly/abc123", is_shortener=True,
                                   resolved_url="http://sbi-kyc-update.example/login"))
    benign_dest = sc.score_link(_link("https://bit.ly/abc123", is_shortener=True, resolved_url="https://docs.example.org/guide"))
    assert plain.top_reasons[0] == "uses a URL shortener"
    assert plain.url_score >= sc.uplift - 1e-6          # shortener alone carries the documented uplift
    assert resolved.url_score > benign_dest.url_score   # the mock-resolved host adds signal
    assert benign_dest.url_score >= sc.uplift - 1e-6    # a safe-looking destination is still risk-raised


def test_no_text_means_final_equals_url(trained):
    from src.classify.scoring import LinkScorer
    s = LinkScorer(trained / "models").score_link(_link("https://docs.example.org/guide"))
    assert s.text_score is None and s.final_score == s.url_score


def test_parsed_email_wrapper_and_duplicate_links(trained):
    """Phase 1 returns ParsedEmail with the Message inside .message; wording must reach the text model."""
    from src.classify.scoring import LinkScorer
    sc = LinkScorer(trained / "models")
    parsed = NS(message=NS(subject="Verify your account", body_text="Your account will be suspended. Scan the QR code to verify now."),
                html=None, blobs=[])
    link = _link("http://hr-payroll-update.example/p1")
    out = sc.score_message(parsed, [link, link])
    assert len(out) == 1 and out[0].text_score is not None
