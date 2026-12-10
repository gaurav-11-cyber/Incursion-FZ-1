"""Turn the eval summary into a compact stdout table and a markdown report."""
from __future__ import annotations

import json
from pathlib import Path

from .context import REPORT_DIR
from .safe import defang_text


def f4(x) -> str:
    return "n/a" if x is None else f"{float(x):.4f}"


def pct(x) -> str:
    return "n/a" if x is None else f"{float(x) * 100:.1f}%"


def _cm(m: dict) -> tuple:
    c = m.get("confusion_matrix") or {}
    return c.get("tp", "-"), c.get("fp", "-"), c.get("tn", "-"), c.get("fn", "-")


def _row(name: str, m: dict | None, w: int = 30) -> str:
    if not m:
        return f"  {name:<{w}} (not available)"
    tp, fp, tn, fn = _cm(m)
    return (f"  {name:<{w}} {f4(m.get('precision')):>9} {f4(m.get('recall')):>7} "
            f"{f4(m.get('false_positive_rate')):>7}  {tp:>5} {fp:>5} {tn:>5} {fn:>5}")


HEAD = f"  {'':<30} {'precision':>9} {'recall':>7} {'FPR':>7}  {'TP':>5} {'FP':>5} {'TN':>5} {'FN':>5}"


def render_table(s: dict) -> str:
    h, c, fx = s["headline"], s["classification"], s["classification"]["fixtures"]
    L = []
    L.append("=" * 88)
    L.append("FZ-1 evaluation   (risk scores for analyst review, not proof of an attack)")
    L.append("=" * 88)
    L.append(f"Headline set: {h['evaluation_set']}")
    L.append(f"  precision {f4(h['precision'])}   recall {f4(h['recall'])}   "
             f"false-positive rate {f4(h['false_positive_rate'])}")
    L.append("")
    org = c.get("organizers_test_set")
    if org and org.get("available"):
        L.append(f"Organizers' test set ({', '.join(org['files'])}), n={org['n']}, threshold fixed beforehand")
        L.append(HEAD)
        L.append(_row("all rows", org))
        for ch, m in (org.get("by_channel") or {}).items():
            L.append(_row(f"  {ch} rows", m))
        L.append("")
    elif org:
        L.append(f"Organizers' set found but not usable: {org.get('reason')}")
        L.append("")
    ho = c.get("heldout_url_split")
    if ho:
        cb = ho["final_score"]["class_balance"]
        L.append(f"Own held-out URL test split: n={ho['final_score']['n']}, "
                 f"{cb['phish']} phishing / {cb['benign']} benign ({pct(cb['phish_share'])} phishing)")
        L.append(HEAD)
        L.append(_row("final score (URL + text)", ho["final_score"]))
        L.append(_row(f"URL model only ({ho.get('url_model_family')})", ho.get("url_model_only")))
        L.append(_row("rule-only baseline", ho.get("rule_baseline")))
        if ho.get("uci_benchmark"):
            L.append(_row("UCI page-feature benchmark", ho["uci_benchmark"]))
        fs = ho["final_score"]
        L.append(f"  precision if phishing were 1% / 10% of mail: "
                 f"{f4(fs.get('precision_if_1pct_phish'))} / {f4(fs.get('precision_if_10pct_phish'))}")
        L.append("")
    cb = fx["class_balance"]
    L.append(f"Fixtures: {fx['n']} messages, {cb['phish']} phishing / {cb['benign']} not "
             f"(demo-sized set, not a production rate)")
    L.append(HEAD)
    b = fx["baselines"]
    L.append(_row("1) silo scanner (no QR)", b["silo_scanner"]))
    L.append(_row("2) rule-only scorer", b["rule_only"]))
    L.append(_row("   full classifier", b["full_classifier"]))
    L.append(_row("3) full pipeline (+correlation)", b["full_pipeline"]))
    mq = fx["qr_phish_missed_by_silo"]
    L.append(f"  Headline gap: silo scanner missed {mq['count']} of {fx['qr_phish_total']} QR phishing "
             f"messages ({', '.join(mq['msg_ids']) or 'none'}); full pipeline caught "
             f"{fx['qr_phish_caught_by_pipeline']['count']} of {fx['qr_phish_total']}.")
    for ch, sys_ in fx["by_channel"].items():
        L.append(f"  by channel [{ch}]:")
        for k in ("silo_scanner", "full_pipeline"):
            L.append(_row(f"    {k}", sys_[k]))
    L.append("")
    cr = s["correlation"]
    L.append(f"Correlation (simulated logs, ground truth known): join accuracy {f4(cr.get('correlation_accuracy'))}, "
             f"grouping accuracy {f4(cr.get('grouping_accuracy'))}, "
             f"join precision {f4(cr.get('join_precision'))}, recall {f4(cr.get('join_recall'))}, "
             f"join FPR {f4(cr.get('join_false_positive_rate'))}")
    ar = s["alert_reduction"]
    L.append(f"Alert reduction: inside incidents {ar['in_incidents']['text']};  whole dataset "
             f"{ar['whole_dataset']['raw_alerts']} raw alerts -> {ar['whole_dataset']['incidents']} incidents + "
             f"{ar['whole_dataset']['standalone']} standalone ({ar['whole_dataset']['ratio']}x)")
    lt = s["latency"]
    e = lt["end_to_end"]
    st = lt["stages_ms"]
    L.append(f"Latency, message file -> incident: median {e['median']} ms, p95 {e['p95']} ms "
             f"({lt['samples']} timings; models loaded once, excluded)")
    L.append(f"  stage medians: ingest+QR {st['ingest_and_qr_decode']['median']} ms, classify "
             f"{st['classify']['median']} ms, correlate {st['correlate']['median']} ms")
    L.append("")
    L.append("Notes:")
    for n in s["notes"]:
        L.append(f"  - {n}")
    if s.get("missing_required"):
        L.append("")
        L.append("WARNING missing required keys: " + ", ".join(s["missing_required"]))
    return "\n".join(L)


def _md_table(header: list, rows: list) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(x) for x in r) + " |")
    return "\n".join(out)


def _mrow(name, m):
    if not m:
        return [name, "n/a", "n/a", "n/a", "-", "-", "-", "-"]
    tp, fp, tn, fn = _cm(m)
    return [name, f4(m.get("precision")), f4(m.get("recall")), f4(m.get("false_positive_rate")), tp, fp, tn, fn]


def render_markdown(s: dict) -> str:
    h, c, fx = s["headline"], s["classification"], s["classification"]["fixtures"]
    cols = ["", "precision", "recall", "FPR", "TP", "FP", "TN", "FN"]
    M = [f"# FZ-1 evaluation summary", "",
         f"_Generated {s['meta']['created_utc']} (seed {s['meta']['seed']}). Risk scores for analyst review, "
         "not proof of an attack. Reproduce with `make eval`._", "",
         "## Headline", "",
         f"- Evaluation set: **{h['evaluation_set']}**",
         f"- Precision **{f4(h['precision'])}**, recall **{f4(h['recall'])}**, "
         f"false-positive rate **{f4(h['false_positive_rate'])}**",
         f"- Incident-correlation accuracy **{f4(h['correlation_accuracy'])}**, "
         f"grouping accuracy **{f4(h['grouping_accuracy'])}**",
         f"- Alert-processing latency (message file to incident): median **{h['latency_median_ms']} ms**, "
         f"p95 **{h['latency_p95_ms']} ms**",
         f"- Alert reduction: **{h['alert_reduction_in_incidents']}** inside incidents; "
         f"{h['alert_reduction_whole_dataset']}x over the whole simulated dataset", ""]
    org = c.get("organizers_test_set")
    if org and org.get("available"):
        M += ["## Organizers' common labeled test set", "",
              f"Files: {', '.join(org['files'])}; n={org['n']}; threshold {org['threshold']:.4f} "
              "(fixed on our validation split).", "",
              _md_table(cols, [_mrow("all rows", org)] +
                        [_mrow(f"{k} rows", v) for k, v in (org.get('by_channel') or {}).items()]), ""]
    ho = c.get("heldout_url_split")
    if ho:
        cb = ho["final_score"]["class_balance"]
        M += ["## Own held-out URL test split", "",
              f"n={ho['final_score']['n']}: {cb['phish']} phishing / {cb['benign']} benign "
              f"({pct(cb['phish_share'])} phishing). Data: {ho.get('data_source')}. "
              f"Wording: {ho.get('text_source')}.", "",
              _md_table(cols, [_mrow("final score (URL + text)", ho["final_score"]),
                               _mrow(f"URL model only ({ho.get('url_model_family')})", ho.get("url_model_only")),
                               _mrow("rule-only baseline", ho.get("rule_baseline")),
                               _mrow("UCI page-feature benchmark", ho.get("uci_benchmark"))]), "",
              f"Precision if phishing were 1% / 10% of mail: "
              f"{f4(ho['final_score'].get('precision_if_1pct_phish'))} / "
              f"{f4(ho['final_score'].get('precision_if_10pct_phish'))}.", ""]
    b = fx["baselines"]
    mq = fx["qr_phish_missed_by_silo"]
    M += [f"## Baselines on the {fx['n']} fixtures", "",
          _md_table(cols, [_mrow("1) silo scanner (plain-text/HTML links only)", b["silo_scanner"]),
                           _mrow("2) rule-only scorer", b["rule_only"]),
                           _mrow("full classifier (QR decode + model)", b["full_classifier"]),
                           _mrow("3) full pipeline (+ correlation)", b["full_pipeline"])]), "",
          f"**Headline gap:** the silo scanner missed {mq['count']} of {fx['qr_phish_total']} QR phishing "
          f"messages; the full pipeline caught {fx['qr_phish_caught_by_pipeline']['count']} of "
          f"{fx['qr_phish_total']}.", "",
          "### By channel", ""]
    for ch, sys_ in fx["by_channel"].items():
        M += [f"**{ch}**", "", _md_table(cols, [_mrow(k, v) for k, v in sys_.items()]), ""]
    M += ["### Per message", "",
          _md_table(["msg", "label", "channel", "silo", "rule", "classifier", "in incident", "pipeline"],
                    [[r["msg_id"], r["label"], r["channel"], r["silo_score"], r["rule_score"], r["full_score"],
                      "yes" if r["in_incident"] else "no", "FLAG" if r["pipeline_flagged"] else "clean"]
                     for r in fx["per_message"]]), ""]
    cr = s["correlation"]
    M += ["## Correlation (simulated logs)", "",
          _md_table(["metric", "value"], [["join accuracy", f4(cr.get("correlation_accuracy"))],
                                          ["grouping accuracy", f4(cr.get("grouping_accuracy"))],
                                          ["join precision", f4(cr.get("join_precision"))],
                                          ["join recall", f4(cr.get("join_recall"))],
                                          ["join false-positive rate", f4(cr.get("join_false_positive_rate"))],
                                          ["alert purity", f4(cr.get("alert_purity"))]]), ""]
    ar = s["alert_reduction"]
    M += ["## Alert reduction", "",
          f"- Inside incidents: {ar['in_incidents']['text']}",
          f"- Whole dataset: {ar['whole_dataset']['raw_alerts']} raw alerts -> {ar['whole_dataset']['incidents']} "
          f"incidents + {ar['whole_dataset']['standalone']} standalone ({ar['whole_dataset']['ratio']}x). "
          f"{ar['whole_dataset']['note']}", ""]
    lt = s["latency"]
    st = lt["stages_ms"]
    M += ["## Latency", "",
          _md_table(["stage", "median ms", "p95 ms"],
                    [["end to end", lt["end_to_end"]["median"], lt["end_to_end"]["p95"]],
                     ["ingest + QR decode", st["ingest_and_qr_decode"]["median"], st["ingest_and_qr_decode"]["p95"]],
                     ["classify", st["classify"]["median"], st["classify"]["p95"]],
                     ["correlate", st["correlate"]["median"], st["correlate"]["p95"]]]), "",
          lt["note"], f"({lt['samples']} timings = {lt['messages']} messages x {lt['runs_per_message']} runs.)", ""]
    M += ["## Assumptions and limits", ""] + [f"- {n}" for n in s["notes"]] + [""]
    return defang_text("\n".join(M))


def save(summary: dict, folder: Path = REPORT_DIR) -> tuple:
    folder.mkdir(parents=True, exist_ok=True)
    jp, mp = folder / "eval_summary.json", folder / "eval_summary.md"
    jp.write_text(json.dumps(summary, indent=2, default=str))
    mp.write_text(render_markdown(summary))
    return jp, mp
