"""Phase 1 done-when checks:
   1. every QR fixture yields the expected decoded link
   2. no network request is made
"""
import json
import re
from pathlib import Path

import pytest

from src.common.config import EXPECTED_PATH, EMAILS_DIR, ROOT
from src.common.defang import defang
from src.ingest import ingest_file
from src.ingest import qr_decoder, shortener
from src.ingest.pipeline import message_files
from src.ingest.url_extractor import extract_html_hrefs, extract_text_urls

EXPECTED = json.loads(Path(EXPECTED_PATH).read_text(encoding="utf-8"))


def _find(msg_id):
    return next(p for p in message_files() if p.stem == msg_id)


def _keyset(items):
    return {(i["source"], i["raw_value"], i["payload_type"]) for i in items}


@pytest.mark.parametrize("msg_id", sorted(EXPECTED))
def test_fixture_links_match_expected(msg_id, no_network):
    _, links = ingest_file(_find(msg_id))
    got = _keyset(l.to_dict() for l in links)
    assert got == _keyset(EXPECTED[msg_id])
    assert not no_network, "ingest tried to use the network"


@pytest.mark.parametrize("msg_id", sorted(EXPECTED))
def test_shortener_fields_and_defang(msg_id, no_network):
    _, links = ingest_file(_find(msg_id))
    by_key = {(l.source, l.raw_value): l for l in links}
    for e in EXPECTED[msg_id]:
        l = by_key[(e["source"], e["raw_value"])]
        assert l.is_shortener == e["is_shortener"]
        assert l.resolved_via == e["resolved_via"]
        assert l.resolved_url == e["resolved_url"]
        assert l.defanged == e["defanged"]
        assert "[.]" in l.defanged or "." not in l.raw_value


# ---- the hard cases called out in the project document ----
def test_hero_message_has_no_text_link_but_has_qr(no_network):
    """The 'silo scanner' sees nothing in msg-001; the QR reader finds the link."""
    parsed, links = ingest_file(_find("msg-001"))
    assert extract_text_urls(parsed.message.body_text) == []
    assert [l.source for l in links] == ["qr_image"]


@pytest.mark.parametrize("msg_id", ["msg-002", "msg-003", "msg-004"])
def test_rotated_blurred_tiny(msg_id, no_network):
    _, links = ingest_file(_find(msg_id))
    assert len(links) == 1 and links[0].source == "qr_image"


def test_two_qr_codes_in_one_image(no_network):
    _, links = ingest_file(_find("msg-005"))
    assert len([l for l in links if l.source == "qr_image"]) == 2


def test_qr_inside_pdf(no_network):
    _, links = ingest_file(_find("msg-006"))
    assert [l.source for l in links] == ["qr_pdf"]


def test_non_url_payloads_are_classified(no_network):
    _, links = ingest_file(_find("msg-007"))
    assert {l.payload_type for l in links} == {"upi", "phone", "wifi"}
    assert all(not l.is_shortener and l.resolved_via == "none" for l in links)


def test_image_without_qr_gives_no_false_hit(no_network):
    _, links = ingest_file(_find("msg-011"))
    assert [l.source for l in links] == ["plain_text"]


# ---- small unit tests ----
def test_defang():
    assert defang("http://paytm-verify-login.example/a?id=1") == \
        "hxxp://paytm-verify-login[.]example/a?id=1"
    assert defang("https://a.b.test/x").startswith("hxxps://")


def test_classify_payload():
    c = qr_decoder.classify_payload
    assert c("https://x.test") == "url" and c("upi://pay?pa=a@b") == "upi"
    assert c("tel:+910000000000") == "phone" and c("WIFI:T:WPA;S:x;;") == "wifi"
    assert c("hello") == "other"


def test_text_url_extraction_strips_punctuation():
    assert extract_text_urls("go to http://a.test/x. Then (http://b.test/y)!") == \
        ["http://a.test/x", "http://b.test/y"]


def test_html_hrefs_only_http():
    html = '<a href="http://a.test/1">a</a><a href="mailto:x@y.test">m</a><a href="/rel">r</a>'
    assert extract_html_hrefs(html) == ["http://a.test/1"]


def test_shortener_resolution_is_local_only(no_network):
    assert shortener.resolve("http://s.shrt.test/x7Kq")[1] == "mock_table"
    assert shortener.resolve("http://s.shrt.test/unknown") == (None, "unresolved")
    assert shortener.resolve("http://plain.example/") == (None, "none")
    assert shortener.is_shortener("https://bit.ly/abc")  # recognised, never contacted


def test_ingest_source_has_no_network_imports():
    """Static guard: the ingest package must not import any network library."""
    banned = re.compile(r"^\s*(import|from)\s+(socket|requests|urllib\.request|http\.client|httpx|aiohttp|urllib3)\b",
                        re.MULTILINE)
    for py in (ROOT / "src" / "ingest").glob("*.py"):
        assert not banned.search(py.read_text(encoding="utf-8")), f"network import in {py.name}"
