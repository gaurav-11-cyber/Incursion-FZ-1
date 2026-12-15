#!/usr/bin/env bash
# Fresh-folder test: proves a stranger can run the project from what is committed.
# Usage: bash scripts/fresh_clone_test.sh [repo path or URL]   (default: this repo, committed HEAD only)
set -euo pipefail
SRC="${1:-$(git rev-parse --show-toplevel)}"
TMP="$(mktemp -d)"
echo "== cloning $SRC into $TMP/repo"
git clone --quiet "$SRC" "$TMP/repo"
cd "$TMP/repo"
PY="${PYTHON:-python3}"
"$PY" -m venv .venv
. .venv/bin/activate
python -m pip install --quiet --upgrade pip
echo "== pip install -r requirements.txt"
pip install --quiet -r requirements.txt
echo "== tests"
python -m pytest -q
echo "== make eval"
make eval > "$TMP/eval.txt"
tail -n 15 "$TMP/eval.txt"
test -s reports/eval_summary.md
echo "== start the dashboard headless and check it answers"
streamlit run app/dashboard.py --server.headless true --server.port 8599 > "$TMP/app.log" 2>&1 &
APP=$!
ok=0
for i in $(seq 1 30); do
  if curl -fs http://localhost:8599/_stcore/health >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
kill "$APP" 2>/dev/null || true
if [ "$ok" = 1 ]; then echo "FRESH CLONE TEST PASSED ($TMP/repo)"; else echo "FRESH CLONE TEST FAILED: dashboard did not answer, see $TMP/app.log"; exit 1; fi
