"""The feature cache is no longer committed. Update ignore rules and docs to say so. Safe to run more than once."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

NEW_LIC = """## What is committed from the datasets

Raw PhishTank, Tranco and UCI files are **not** committed (`data/raw` is git-ignored). Trained models are committed.
The numeric feature cache used by analyst-feedback retraining (`data/eval_cache/url_features.npz`) is **not**
committed either, because the PhishTank and Tranco terms for sharing derived data are unconfirmed. To use feedback
retraining you rebuild it once from your own copy of the data with `python -m src.feedback cache`. Everything else, and
the Analyst feedback page's buttons and label storage, works without it; only the retrain step needs it.

"""


def sub_between(text: str, start: str, end: str, new: str) -> str:
    if start not in text or end not in text:
        return text
    a = text.index(start)
    b = text.index(end, a)
    return text[:a] + new + text[b:]


def main() -> None:
    lic = ROOT / "docs" / "LICENSES_AND_DISCLOSURES.md"
    if lic.exists():
        t = lic.read_text(encoding="utf-8")
        t = sub_between(t, "## What is committed from the datasets", "## Safety statement", NEW_LIC)
        lic.write_text(t, encoding="utf-8")
        print("updated", lic.relative_to(ROOT))

    data = ROOT / "docs" / "DATA_AND_ASSUMPTIONS.md"
    if data.exists():
        t = data.read_text(encoding="utf-8")
        old = "- `data/eval_cache/url_features.npz` holds numbers only"
        if old in t:
            a = t.index(old)
            b = t.index("\n- Refit:", a)
            t = t[:a] + ("- `data/eval_cache/url_features.npz` (numbers only, no URLs) is built locally by "
                         "`python -m src.feedback cache` from `data/raw` and is git-ignored, not committed. The command "
                         "checks that the cache reproduces the saved held-out report.") + t[b:]
            data.write_text(t, encoding="utf-8")
            print("updated", data.relative_to(ROOT))

    gi = ROOT / ".gitignore"
    t = gi.read_text(encoding="utf-8") if gi.exists() else ""
    if "data/eval_cache/" not in t:
        t = t.rstrip("\n") + "\n\n# round2: derived from PhishTank/Tranco, terms unconfirmed\ndata/eval_cache/\n"
        gi.write_text(t, encoding="utf-8")
        print("updated .gitignore")


if __name__ == "__main__":
    main()
