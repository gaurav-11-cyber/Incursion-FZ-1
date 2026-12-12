"""Bring the docs in line with the retrained link model. Reads the numbers from reports/ and models/.
Safe to run more than once. Run it after every retrain:  python tools/apply_phase6_retrain_docs.py
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BEGIN, END = "<!-- phase6b:begin -->", "<!-- phase6b:end -->"


def load(rel):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def put(path: Path, body: str) -> None:
    text = path.read_text(encoding="utf-8")
    block = f"{BEGIN}\n{body}\n{END}"
    if BEGIN in text and END in text:
        head, rest = text.split(BEGIN, 1)
        text = head + block + rest.split(END, 1)[1]
    else:
        text = text.rstrip("\n") + "\n\n" + block + "\n"
    path.write_text(text, encoding="utf-8")
    print("updated", path.relative_to(ROOT))


def main() -> None:
    m, meta = load("reports/phase2_metrics.json"), load("models/classifier_meta.json")
    fam = m["meta"]["url_model_family"]
    rows = {"url": m["url_models"][fam]["test"], "rule": m["rule_baseline"]["test"],
            "host": m["host_only_ablation"]["test"], "final": m["final_score"]["test"]}
    w = float(meta["url_weight"])
    text_pct = round((1 - w) * 100)
    cb = rows["final"]["class_balance"]

    def row(label, r):
        return f"| {label} | {r['precision']:.3f} | {r['recall']:.3f} | {r['false_positive_rate']:.4f} |"

    # 1) README results table
    readme = ROOT / "README.md"
    txt = readme.read_text(encoding="utf-8")
    for prefix, label, key in (("| URL model", "URL model (gradient boosting, selected on validation)", "url"),
                               ("| Rule-only baseline", "Rule-only baseline", "rule"),
                               ("| Host-only ablation", "Host-only ablation", "host"),
                               ("| Final score", "Final score (URL + text)", "final")):
        txt = re.sub(rf"^{re.escape(prefix)}.*$", row(label, rows[key]), txt, count=1, flags=re.M)
    txt = re.sub(r"\*\*Results \(our held-out test split, [\d,]+ links, about \d+% phishing;",
                 f"**Results (our held-out test split, {rows['final']['n']:,} links, about {cb['phish_share']:.0%} phishing;",
                 txt, count=1)
    readme.write_text(txt, encoding="utf-8")

    # 2) weight wording written by the Phase 6 block and the architecture note
    arch = ROOT / "docs" / "ARCHITECTURE.md"
    arch.write_text(re.sub(r"`[\d.]+ x URL \+ [\d.]+ x text` score", f"`{w:.2f} x URL + {1 - w:.2f} x text` score",
                           arch.read_text(encoding="utf-8")), encoding="utf-8")
    data = ROOT / "docs" / "DATA_AND_ASSUMPTIONS.md"
    data.write_text(re.sub(r"The wording score is (?:only )?\d+% of the final score",
                           f"The wording score is {text_pct}% of the final score",
                           data.read_text(encoding="utf-8")), encoding="utf-8")

    # 3) the honest account of the retrain
    stress_now = load("reports/phase6_benign_stress.json")
    before_p = ROOT / "reports" / "phase6_benign_stress_before.json"
    before = load("reports/phase6_benign_stress_before.json") if before_p.exists() else None
    stress_line = (f"- Safe-link stress set ({stress_now['n']} hand-written safe links with ordinary paths, never used "
                   f"for training or tuning): {stress_now['false_alarms']} false alarms "
                   f"({stress_now['false_alarm_rate']:.0%})"
                   + (f", down from {before['false_alarms']} ({before['false_alarm_rate']:.0%}) before the retrain."
                      if before else "."))
    notes = []
    if before and stress_now["false_alarm_rate"] < before["false_alarm_rate"]:
        notes.append("- Held-out numbers can look worse than the first version on purpose: the old safe links were too "
                     "easy, so the earlier figures were too good.")
    if rows["final"]["precision_if_1pct_phish"] < 0.5:
        notes.append("- At realistic prevalence (1% phishing) most flags would still be false alarms. This is a triage "
                     "score for an analyst, not a verdict.")
    if stress_now["false_alarms"]:
        notes.append("- The stress set is small, written by us, and still shows false alarms. The safe links in the "
                     "held-out split come from the same generator as the training links, so they stay more regular "
                     "than real traffic.")
    notes.append(f"- The final-score weight ({w:.2f} URL / {1 - w:.2f} text) was chosen on validation using a synthetic "
                 "wording corpus that the text model separates perfectly, so the combined row is optimistic. The "
                 "URL-only row is the cautious figure.")
    if rows["final"]["false_positive_rate"] > float(meta.get("fpr_cap", 0.02)):
        notes.append(f"- The final-score test false-positive rate ({rows['final']['false_positive_rate']:.1%}) is above "
                     f"the {float(meta.get('fpr_cap', 0.02)):.0%} cap used to pick the threshold on validation.")
    honest = "\n".join(notes)
    body = f"""## Link-model retrain: more varied safe links (Phase 6)

**What went wrong.** Tranco gives domains only, so safe training links were domain + a path from about 28 fixed
templates. The model learned that an unfamiliar path means phishing. Ordinary safe links such as a news article or a
school notice were flagged.

**What changed.** Safe links now get paths from `src/classify/benign_paths.py` (open vocabulary, random depth, ids,
file endings, query strings) for 70% of
them. The rest keep the old hand-written shapes, including login-like paths. Models, thresholds and reports were retrained.

**Result on our held-out split (n={rows['final']['n']}, {cb['phish_share']:.0%} phishing).**

| Model | Precision | Recall | False-positive rate |
|---|---|---|---|
| URL model | {rows['url']['precision']:.3f} | {rows['url']['recall']:.3f} | {rows['url']['false_positive_rate']:.4f} |
| Final score (URL + text) | {rows['final']['precision']:.3f} | {rows['final']['recall']:.3f} | {rows['final']['false_positive_rate']:.4f} |

Precision if phishing were 1% / 10% of mail: {rows['final']['precision_if_1pct_phish']:.3f} / {rows['final']['precision_if_10pct_phish']:.3f}.
{stress_line}

**Read this honestly.**
{honest}"""
    put(readme, body)
    put(data, body)


if __name__ == "__main__":
    main()
