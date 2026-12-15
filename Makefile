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

# phase5:begin
.PHONY: run eval app

run:        ## Phase 1-4 pipeline: read fixtures, then build incidents
	$(MAKE) ingest
	$(MAKE) correlate

eval:       ## print and save every required number (reports/eval_summary.*)
	python -m src.evaluate

app:        ## open the Streamlit dashboard
	streamlit run app/dashboard.py
# phase5:end

# phase6:begin
.PHONY: feedback-cache feedback-demo feedback-retrain feedback-reset

feedback-cache:    ## build the numeric feature cache once (needs data/raw)
	python -m src.feedback cache

feedback-demo:     ## load the 3 prepared analyst labels
	python -m src.feedback demo

feedback-retrain:  ## refit the link model with the labels and print before/after
	python -m src.feedback retrain

feedback-reset:    ## delete labels, refit model and saved comparison
	python -m src.feedback reset
# phase6:end

# phase7:begin
.PHONY: fresh-test

fresh-test: ## clone the committed repo into a temp folder, install, test, eval, start the app
	bash scripts/fresh_clone_test.sh
# phase7:end
