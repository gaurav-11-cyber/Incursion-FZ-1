"""Phase 6 bonus 1: Hindi / Marathi fixtures go through the normal pipeline, English scores are unchanged."""
import json
from pathlib import Path

import pytest

from src.classify import multilingual as ml
from src.classify.scoring import LinkScorer
from src.ingest import ingest_file
from src.ingest.pipeline import message_files

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_LINKS = {
    "msg-101": ["http://demobank-verify-login.example/a?id=101"],
    "msg-102": ["http://demobank-kyc-update.example/verify?u=102"],
    "msg-103": ["https://docs.example/canteen-menu"],
    "msg-104": [],
}


@pytest.fixture(scope="module")
def scorer():
    return LinkScorer()


def test_all_multilingual_fixtures_present():
    assert [p.stem for p in message_files(ml.FIXTURE_DIR)] == sorted(EXPECTED_LINKS)


@pytest.mark.parametrize("msg_id", sorted(EXPECTED_LINKS))
def test_qr_decodes_offline(msg_id, no_network):
    _, links = ingest_file(ml.FIXTURE_DIR / f"{msg_id}.json")
    assert [l.raw_value for l in links] == EXPECTED_LINKS[msg_id]
    assert not no_network


def test_devanagari_wording_uses_its_own_model(scorer):
    parsed, links = ingest_file(ml.FIXTURE_DIR / "msg-101.json")
    score = scorer.score_message(parsed, links)[0]
    m = parsed.message
    assert score.text_score == round(ml.score_text(f"{m.subject} {m.body_text}"), 4)
    assert score.final_score >= scorer.threshold


def test_links_in_the_wording_do_not_change_the_language_choice():
    text = "खाता बंद होगा http://demobank-verify-login.example/a/very/long/latin/path?id=101"
    assert ml.is_devanagari(text)
    assert ml.score_text(text) == ml.score_text("खाता बंद होगा")


def test_english_fixture_scores_are_unchanged(scorer):
    stored = [json.loads(line) for line in
              (ROOT / "reports" / "link_scores.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    current = []
    for path in message_files():
        parsed, links = ingest_file(path)
        current += [(s.msg_id, s.url, s.final_score) for s in scorer.score_message(parsed, links)]
    assert sorted(current) == sorted((r["msg_id"], r["url"], r["final_score"]) for r in stored)
