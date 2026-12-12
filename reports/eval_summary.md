# FZ-1 evaluation summary

_Generated 2026-12-12T18:26:08+00:00 (seed 42). Risk scores for analyst review, not proof of an attack. Reproduce with `make eval`._

## Headline

- Evaluation set: **our own held-out URL test split (n=4138, 50% phishing) - organizers' set not found**
- Precision **0.9690**, recall **0.9553**, false-positive rate **0.0303**
- Incident-correlation accuracy **1.0000**, grouping accuracy **1.0000**
- Alert-processing latency (message file to incident): median **581.309 ms**, p95 **1685.823 ms**
- Alert reduction: **11 alerts -> 4 incidents (2.8x)** inside incidents; 1.053x over the whole simulated dataset

## Own held-out URL test split

n=4138: 2058 phishing / 2080 benign (49.7% phishing). Data: REAL (PhishTank snapshot + Tranco domains). Wording: SYNTHETIC wording corpus (optimistic: far easier than real mail).

|  | precision | recall | FPR | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| final score (URL + text) | 0.9690 | 0.9553 | 0.0303 | 1966 | 63 | 2017 | 92 |
| URL model only (hist_gradient_boosting) | 0.9793 | 0.8970 | 0.0187 | 1846 | 39 | 2041 | 212 |
| rule-only baseline | 0.9539 | 0.2012 | 0.0096 | 414 | 20 | 2060 | 1644 |
| UCI page-feature benchmark | 0.9768 | 0.9418 | 0.0238 | 421 | 10 | 411 | 26 |

Precision if phishing were 1% / 10% of mail: 0.2416 / 0.7780.

## Baselines on the 12 fixtures

|  | precision | recall | FPR | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1) silo scanner (plain-text/HTML links only) | 1.0000 | 0.2222 | 0.0000 | 2 | 0 | 3 | 7 |
| 2) rule-only scorer | 1.0000 | 0.5556 | 0.0000 | 5 | 0 | 3 | 4 |
| full classifier (QR decode + model) | 1.0000 | 0.7778 | 0.0000 | 7 | 0 | 3 | 2 |
| 3) full pipeline (+ correlation) | 1.0000 | 0.8889 | 0.0000 | 8 | 0 | 3 | 1 |

**Headline gap:** the silo scanner missed 7 of 8 QR phishing messages; the full pipeline caught 7 of 8.

### By channel

**qr**

|  | precision | recall | FPR | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| silo_scanner | 1.0000 | 0.1250 | 0.0000 | 1 | 0 | 1 | 7 |
| rule_only | 1.0000 | 0.6250 | 0.0000 | 5 | 0 | 1 | 3 |
| full_classifier | 1.0000 | 0.7500 | 0.0000 | 6 | 0 | 1 | 2 |
| full_pipeline | 1.0000 | 0.8750 | 0.0000 | 7 | 0 | 1 | 1 |

**plain**

|  | precision | recall | FPR | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| silo_scanner | 1.0000 | 1.0000 | 0.0000 | 1 | 0 | 2 | 0 |
| rule_only | n/a | 0.0000 | 0.0000 | 0 | 0 | 2 | 1 |
| full_classifier | 1.0000 | 1.0000 | 0.0000 | 1 | 0 | 2 | 0 |
| full_pipeline | 1.0000 | 1.0000 | 0.0000 | 1 | 0 | 2 | 0 |

### Per message

| msg | label | channel | silo | rule | classifier | in incident | pipeline |
|---|---|---|---|---|---|---|---|
| msg-001 | phish_qr | qr | 0.0 | 0.8333 | 0.9918 | yes | FLAG |
| msg-002 | phish_qr | qr | 0.0 | 0.8333 | 0.431 | yes | FLAG |
| msg-003 | phish_qr | qr | 0.0 | 0.8333 | 0.9538 | yes | FLAG |
| msg-004 | phish_qr | qr | 0.0 | 0.3333 | 0.9683 | no | FLAG |
| msg-005 | phish_qr | qr | 0.0 | 0.3333 | 0.7834 | yes | FLAG |
| msg-006 | phish_qr | qr | 0.0 | 0.3333 | 0.3951 | no | clean |
| msg-007 | qr_nonurl | qr | 0.0 | 0.0 | 0.0 | no | clean |
| msg-008 | phish_qr | qr | 0.8312 | 0.6667 | 0.8312 | no | FLAG |
| msg-009 | phish_link | plain | 0.8941 | 0.3333 | 0.8941 | yes | FLAG |
| msg-010 | benign | plain | 0.0 | 0.0 | 0.0 | no | clean |
| msg-011 | benign | plain | 0.1335 | 0.0 | 0.1335 | no | clean |
| msg-012 | phish_qr | qr | 0.0 | 0.8333 | 0.915 | no | FLAG |

## Correlation (simulated logs)

| metric | value |
|---|---|
| join accuracy | 1.0000 |
| grouping accuracy | 1.0000 |
| join precision | 1.0000 |
| join recall | 1.0000 |
| join false-positive rate | 0.0000 |
| alert purity | 1.0000 |

## Alert reduction

- Inside incidents: 11 alerts -> 4 incidents (2.8x)
- Whole dataset: 119 raw alerts -> 4 incidents + 109 standalone (1.053x). raw alerts / (incidents + standalone alerts); most login alerts are unrelated to any email, so the whole-dataset ratio is small by design

## Latency

| stage | median ms | p95 ms |
|---|---|---|
| end to end | 581.309 | 1685.823 |
| ingest + QR decode | 573.722 | 1685.629 |
| classify | 7.086 | 15.161 |
| correlate | 0.215 | 0.401 |

message file in -> scored and correlated. Models and the log index are loaded once and excluded; one warm-up pass is discarded. Per-message timing, one message at a time.
(60 timings = 12 messages x 5 runs.)

## Assumptions and limits

- data/test_set is empty, so the headline numbers come from OUR OWN held-out test split (PhishTank snapshot + Tranco, never used for training or tuning). They are NOT comparable with other teams' numbers. Drop the organizers' file into data/test_set and re-run make eval.
- The combined (URL + text) score pairs each URL with a wording drawn from a SYNTHETIC corpus (optimistic: far easier than real mail). The URL-only row is the more honest estimate of link-risk quality.
- The held-out split has about 50% phishing. In real mail phishing is rare, so use the precision_if_1pct_phish / precision_if_10pct_phish columns before quoting precision.
- The QR vs plain-link split and the three baselines run on the 12 hand-built fixtures only. That is a demo-sized set: it shows the QR gap, not a production rate.
- Fixture msg-007 (non-URL QR) counts as a negative: there is no web link to classify.
- Silo scanner = same classifier, but it may only read plain-text and HTML links. Rule-only = the hand-written rules on every decoded link. Full pipeline = QR decode + classifier + correlation (a message counts as caught if it is flagged or joined into an incident).
- Correlation and alert-reduction numbers use simulated logs with seeded, injected attacks. They show the method works on known patterns, not production performance.
- Scores are risk indicators for analyst review, never proof that a person or account is guilty.
