"""Analyst feedback loop (Phase 6 bonus 3): Confirm / Reject links, refit the link model, compare before and after.

Everything is offline. Feedback is stored in a local file, the refit never sees the held-out test split, and
the base models in models/ are never overwritten (the refit model lives in models/feedback/ and can be reset).
"""
