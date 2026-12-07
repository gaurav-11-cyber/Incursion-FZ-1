# Quishing-to-Incident (FZ-1)

Reads a suspicious email, decodes the QR code inside it **without visiting the link**,
and (in later phases) scores the link, finds a strange login for the same user and joins
everything into one incident timeline.

**Status: Phase 1 done** (email and QR reader). Phases 2 to 7 are next.

## Run (Phase 1)

```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate        macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt

python -m pytest -q          # all tests should pass
python -m src.ingest         # decode every fixture and print defanged links
python scripts/make_fixtures.py   # optional: rebuild the fixtures
```

## Safety rules built in
- No network calls anywhere in `src/ingest` (a test blocks sockets and a second test scans imports).
- Shortened links are looked up in `data/fixtures/short_links.json` only.
- Links are defanged on screen: `hxxp://paytm-verify-login[.]example/a?id=1`.
- Fixtures use reserved domains (`.example`, `.test`) only.
- Outputs are risk signals for review, never proof of guilt.

## Layout
See `docs/ARCHITECTURE.md`. Data sources and assumptions: `docs/DATA_AND_ASSUMPTIONS.md`.
