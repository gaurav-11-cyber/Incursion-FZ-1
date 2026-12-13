"""Paths and constants for the feedback loop."""
from pathlib import Path

from src.classify import settings as CS

ROOT = CS.REPO_ROOT
FEEDBACK_FILE = ROOT / "data" / "feedback" / "feedback.jsonl"          # local, git-ignored, resettable
DEMO_FEEDBACK_FILE = ROOT / "data" / "fixtures" / "demo_feedback.jsonl"  # prepared set for the demo, committed
CACHE_FILE = ROOT / "data" / "eval_cache" / "url_features.npz"          # numeric features only, no URLs
FEEDBACK_MODELS_DIR = ROOT / "models" / "feedback"                     # refit model; deleted by reset
REPORT_FILE = ROOT / "reports" / "phase6_feedback_compare.json"
STRESS_FILE = ROOT / "data" / "fixtures" / "benign_stress.txt"

# One analyst label is a single row among ~19,000 training rows, so it would have no effect at weight 1.
# Each feedback row therefore counts as FEEDBACK_WEIGHT rows. A documented choice, not tuned on the test split.
FEEDBACK_WEIGHT = 20.0
