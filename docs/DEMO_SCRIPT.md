# Demo script (3 to 4 minutes)

Before recording: `make eval`, then `make app`, browser at 100% zoom, sidebar visible. Record one take of about 3:30.
Say "defanged" aloud once so the jury hears that nothing is opened.

| Time | On screen | Say |
|---|---|---|
| 0:00 | Title and **Inbox & ingest** | "Phishing now hides its link inside a QR image. Normal scanners read text links, so they see nothing. We decode the image offline, score what is inside, and connect it to what happened next on the account. No link is ever opened." |
| 0:25 | **Email analysis**, msg-001 | "This email says verify your account and scan the code. Here is the QR image and the link we decoded from it, shown defanged." |
| 0:50 | Scroll to **Silo scanner vs our pipeline** | "A text-only scanner says CLEAN because it cannot see the image. Our pipeline says FLAGGED." |
| 1:10 | Open **Why was this flagged?** | "No black box: link score, wording score, how they combine, the threshold, plain-English reasons, and a what-if table showing which parts of the link drive the score." |
| 1:40 | **Incident view**, inc-1 | "Now the part that matters to a security team. The same user had an unusual login from Frankfurt shortly after, and a mailbox forwarding rule from the same address. We join them into one incident, and this panel shows why: same person, close in time, same trail." |
| 2:15 | **Logs view** | "The logs are simulated by a seeded generator we document exactly: 100 users, 30 days, 43 injected attacks. Most login alerts are false alarms, so we never join on identity alone." |
| 2:40 | **Email analysis**, msg-101 (Hindi) | "Bonus: Hindi and Marathi wording, because local phishing is not only in English." |
| 2:55 | **Analyst feedback** | "An analyst can confirm or reject a verdict. The model refits and we show before and after on a held-out split it never trained on. Base models are never overwritten; reset restores them." |
| 3:15 | **Metrics** | "Numbers on our own held-out split of public PhishTank and Tranco data, since no dataset is provided: link model precision about 0.98, the text-only scanner missed 7 of 8 QR messages, 11 alerts became 4 incidents. These are simulated logs and small fixtures, so we call them evidence the method works, not production rates." |
| 3:40 | End on README | "Everything runs offline with three commands. Thank you." |

Numbers to read from the Metrics page at record time, not from this table, because `make eval` may have refreshed them.

Backup if the app fails: run `make eval` and show `reports/eval_summary.md`, and the Demo replay page.
