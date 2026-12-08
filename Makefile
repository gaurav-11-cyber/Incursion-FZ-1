# On Windows without `make`, run the python commands on the right directly.
fixtures:   ## rebuild the QR/email fixtures (offline)
	python scripts/make_fixtures.py

ingest:     ## run the Phase 1 reader over all fixtures
	python -m src.ingest

test:       ## run the unit tests
	python -m pytest -q

.PHONY: fixtures ingest test

# phase4:begin
correlate:
	python -m src.correlate

correlate-eval:
	python -m src.correlate.evaluate
# phase4:end
