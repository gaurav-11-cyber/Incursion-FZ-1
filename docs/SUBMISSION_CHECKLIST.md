# Submission checklist (submit evening of 18 Dec 2026; 19 Dec is an emergency buffer only)

## Confirm with the organizers (ask today, in writing)
- [ ] What to submit: repository link, zip, video, slides, report? Formats and size limits.
- [ ] Repository visibility: ours is private. Add the organizers' GitHub accounts, or make it public, or send a zip.
- [ ] Is the common labelled test set available? Format and where to get it.
- [ ] Is a hosted demo allowed, or must it run locally?

## Code and data
- [ ] `make fresh-test` passes (clones the committed repo, makes a venv, installs, tests, `make eval`, starts the app).
- [ ] `git status` is clean; nothing needed is git-ignored (models/, data/logs, data/fixtures, data/eval_cache are committed).
- [ ] No real personal data, no live URLs, no secrets in the repo (`git grep -n "http" -- . ":!docs" | head`).
- [ ] If the organizers' test set arrives: copy it to `data/test_set/`, run `make eval`, do not tune on it.

## Disclosure
- [ ] Fill in the Tranco list ID in `docs/LICENSES_AND_DISCLOSURES.md`.
- [ ] Confirm PhishTank terms; decide whether `data/eval_cache/url_features.npz` stays in the repo.
- [ ] README results match `reports/eval_summary.md` (re-run `python tools/apply_phase7_docs.py` after `make eval`).

## Presentation
- [ ] Demo video (3 to 4 min) recorded from `docs/DEMO_SCRIPT.md`, watched once end to end.
- [ ] README screenshots or a short GIF added (Email analysis, Incident view).
- [ ] Slides if required: problem, QR gap, architecture picture, results with caveats, limitations, demo.
