"""Shared paths and constants. Nothing here touches the network."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = ROOT / "data" / "fixtures"
EMAILS_DIR = FIXTURES_DIR / "emails"
SHORT_LINKS_PATH = FIXTURES_DIR / "short_links.json"
EXPECTED_PATH = FIXTURES_DIR / "expected.json"
REPORTS_DIR = ROOT / "reports"

# Hosts we treat as "URL shortener" (a risk feature in Phase 2).
# Real services are listed so the feature works on real-looking data, but we
# NEVER connect to them. Fixture shorteners use the reserved .test domain.
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "ow.ly",
    "goo.gl", "buff.ly", "shorturl.at", "tiny.cc",
    "s.shrt.test", "go.shrt.test",  # fixture-only fake shorteners
}

# QR decoding limits (keep decoding fast and bounded)
MAX_IMAGE_SIDE = 3000        # larger images are scaled down before decoding
TARGET_MIN_SIDE = 600        # small images are scaled up to about this size
PDF_RENDER_DPI = 200
MAX_SHORTENER_HOPS = 3
