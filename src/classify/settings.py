"""Paths and constants for Phase 2. One place to change anything.

Named settings.py (not config.py) so it never clashes with src/common/config.py.
"""
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# --- input data (static files, never in git) ---
DATA_RAW = REPO_ROOT / "data" / "raw"
PHISHTANK_CSV = DATA_RAW / "phishtank_online-valid.csv"
TRANCO_CSV = DATA_RAW / "tranco" / "top-1m.csv"
UCI_ARFF = DATA_RAW / "uci_phishing" / "Training Dataset.arff"
# Optional real message-text corpus (columns: text,label with label 1=phish, 0=benign).
TEXT_CSV = DATA_RAW / "email_text" / "messages.csv"

# --- outputs ---
MODELS_DIR = REPO_ROOT / "models"
REPORTS_DIR = REPO_ROOT / "reports"
URL_MODEL_PATH = MODELS_DIR / "url_model.joblib"
TEXT_MODEL_PATH = MODELS_DIR / "text_model.joblib"
UCI_MODEL_PATH = MODELS_DIR / "uci_benchmark.joblib"
META_PATH = MODELS_DIR / "classifier_meta.json"

# --- reproducibility ---
SEED = 42

# --- data preparation ---
SPLIT_FRACTIONS = (0.70, 0.15, 0.15)  # train / validation / test, split by domain group
MAX_PER_GROUP = 3                     # max phishing URLs kept per host group (stops one host dominating)
BENIGN_RATIO = 1.0                    # benign rows per phishing row in the training set
TRANCO_TOP = 200_000                  # sample benign domains from the top N Tranco ranks

# --- model selection / thresholds (all chosen on VALIDATION only) ---
FPR_CAP = 0.02            # threshold = best F1 among thresholds with validation FPR <= this
CALIBRATION_METHOD = "isotonic"
TOP_K_REASONS = 3

# --- final score ---
# final = w * url_score + (1 - w) * text_score, w chosen on validation inside this grid.
# The URL model is the main model, so the grid never lets text outweigh it.
URL_WEIGHT_GRID = [0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95]
TEXT_MISMATCH_RATE = 0.15  # validation pairs: how often the wording disagrees with the link's label

# --- shortener handling ---
# A shortener hides the destination, so using one is itself a risk signal.
# score' = score + (1 - score) * SHORTENER_UPLIFT  (documented, not learned)
SHORTENER_UPLIFT = 0.25

# --- benign path variety (Phase 6 fix) ---
VARIED_PATH_SHARE = 0.70   # share of benign links that get a path from benign_paths.py
