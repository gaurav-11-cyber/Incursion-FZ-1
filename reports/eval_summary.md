# FZ-1 evaluation summary

_Generated 2026-12-10T05:59:03+00:00 (seed 42). Risk scores for analyst review, not proof of an attack. Reproduce with `make eval`._

## Headline

- Evaluation set: **our own held-out URL test split (n=4138, 49% phishing) - organizers' set not found**
- Precision **0.9979**, recall **0.9381**, false-positive rate **0.0019**
- Incident-correlation accuracy **1.0000**, grouping accuracy **1.0000**
- Alert-processing latency (message file to incident): median **578.928 ms**, p95 **1706.557 ms**
- Alert reduction: **11 alerts -> 4 incidents (2.8x)** inside incidents; 1.053x over the whole simulated dataset

## Own held-out URL test split

n=4138: 2036 phishing / 2102 benign (49.2% phishing). Data: REAL (PhishTank snapshot + Tranco domains). Wording: SYNTHETIC wording corpus (optimistic: far easier than real mail).

|  | precision | recall | FPR | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| final score (URL + text) | 0.9979 | 0.9381 | 0.0019 | 1910 | 4 | 2098 | 126 |
| URL model only (hist_gradient_boosting) | 0.9897 | 0.9465 | 0.0095 | 1927 | 20 | 2082 | 109 |
| rule-only baseline | 0.9541 | 0.1837 | 0.0086 | 374 | 18 | 2084 | 1662 |
| UCI page-feature benchmark | 0.9768 | 0.9418 | 0.0238 | 421 | 10 | 411 | 26 |

Precision if phishing were 1% / 10% of mail: 0.8328 / 0.9821.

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
| msg-001 | phish_qr | qr | 0.0 | 0.8333 | 0.9953 | yes | FLAG |
| msg-002 | phish_qr | qr | 0.0 | 0.8333 | 0.4246 | yes | FLAG |
| msg-003 | phish_qr | qr | 0.0 | 0.8333 | 0.8195 | yes | FLAG |
| msg-004 | phish_qr | qr | 0.0 | 0.3333 | 0.9838 | no | FLAG |
| msg-005 | phish_qr | qr | 0.0 | 0.3333 | 0.8782 | yes | FLAG |
| msg-006 | phish_qr | qr | 0.0 | 0.3333 | 0.1189 | no | clean |
| msg-007 | qr_nonurl | qr | 0.0 | 0.0 | 0.0 | no | clean |
| msg-008 | phish_qr | qr | 0.9109 | 0.6667 | 0.9109 | no | FLAG |
| msg-009 | phish_link | plain | 0.9613 | 0.3333 | 0.9613 | yes | FLAG |
| msg-010 | benign | plain | 0.0 | 0.0 | 0.0 | no | clean |
| msg-011 | benign | plain | 0.7488 | 0.0 | 0.7488 | no | clean |
| msg-012 | phish_qr | qr | 0.0 | 0.8333 | 0.9733 | no | FLAG |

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
| end to end | 578.928 | 1706.557 |
| ingest + QR decode | 574.21 | 1706.38 |
| classify | 4.213 | 8.274 |
| correlate | 0.217 | 0.422 |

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
