"""Score the AI analyst against the operator's blind labels, and against the rules' own severity (docs/10 section 8).

    python grc/evaluation/score_labels.py --labels incident-labels.xlsx --selection selection.json --notes notes.json [--out report.md]

selection.json comes from make_sheet.py; notes.json maps incident uid -> the analysis note stored for it. The report
answers three questions: does the AI agree with a human on intent, severity and "needs a human"; does it beat the rules
on severity; and where does it miss (a human wanted to look, the AI said no) or overclaim (high confidence, wrong).
Missing an incident costs more than a false alarm, so the two are counted separately.
"""
import argparse
import json
import math
from collections import Counter
from pathlib import Path

from openpyxl import load_workbook


def load_labels(path: Path) -> dict:
    """uid -> {intent, severity, needs_human, comment}; rows with no label at all are left out."""
    ws = load_workbook(path, data_only=True)["Label these"]
    out = {}
    for row in ws.iter_rows(min_row=2, values_only=True):
        _id, _facts, intent, severity, needs, comment, uid = (list(row) + [None] * 7)[:7]
        if not uid or not (intent or severity or needs):
            continue
        out[uid] = {"intent": intent, "severity": int(severity) if severity not in (None, "") else None,
                    "needs_human": {"yes": True, "no": False}.get(str(needs).strip().lower()) if needs else None, "comment": comment or ""}
    return out


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% interval for a proportion: with about 30 incidents it is wide, and the report says so."""
    if n == 0:
        return (0.0, 1.0)
    p, d = k / n, 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def score(labels: dict, selection: list[dict], notes: dict) -> dict:
    rows = []
    for s in selection:
        lab, note = labels.get(s["uid"]), notes.get(s["uid"])
        if lab and note and note.get("status") == "ok":
            rows.append({"id": s["id"], "rule": s["rule"], "rule_sev": s["rule_severity_id"], "h": lab, "ai": note})
    n = len(rows)
    intent_ok = sum(r["h"]["intent"] == r["ai"]["intent"] for r in rows)
    sev = [r for r in rows if r["h"]["severity"] and r["ai"].get("suggested_severity")]
    err_ai = [r["ai"]["suggested_severity"] - r["h"]["severity"] for r in sev]
    err_rule = [r["rule_sev"] - r["h"]["severity"] for r in sev]
    closer = Counter("ai" if abs(a) < abs(b) else "rules" if abs(b) < abs(a) else "tie" for a, b in zip(err_ai, err_rule))
    nh = [r for r in rows if r["h"]["needs_human"] is not None]
    missed = [r["id"] for r in nh if r["h"]["needs_human"] and not r["ai"]["needs_human"]]
    extra = [r["id"] for r in nh if not r["h"]["needs_human"] and r["ai"]["needs_human"]]
    overconfident = [r["id"] for r in rows if r["ai"].get("confidence") == "high" and r["h"]["intent"] != r["ai"]["intent"]]
    mean = lambda xs: sum(xs) / len(xs) if xs else None
    return {"labelled": len(labels), "scored": n, "unscored": [s["id"] for s in selection if s["uid"] not in labels or s["uid"] not in notes],
            "intent": {"agree": intent_ok, "n": n, "ci": wilson(intent_ok, n),
                       "confusions": Counter((r["h"]["intent"], r["ai"]["intent"]) for r in rows if r["h"]["intent"] != r["ai"]["intent"])},
            "severity": {"n": len(sev), "exact": sum(e == 0 for e in err_ai), "within_one": sum(abs(e) <= 1 for e in err_ai),
                         "bias_ai": mean(err_ai), "mae_ai": mean([abs(e) for e in err_ai]),
                         "rule_exact": sum(e == 0 for e in err_rule), "rule_within_one": sum(abs(e) <= 1 for e in err_rule),
                         "bias_rule": mean(err_rule), "mae_rule": mean([abs(e) for e in err_rule]), "closer": dict(closer)},
            "needs_human": {"n": len(nh), "agree": sum(r["h"]["needs_human"] == r["ai"]["needs_human"] for r in nh), "missed": missed, "extra": extra},
            "overconfident": overconfident, "rows": rows}


def render(res: dict) -> str:
    i, s, h = res["intent"], res["severity"], res["needs_human"]
    pct = lambda k, n: f"{k}/{n} ({100 * k / n:.0f}%)" if n else "n/a"
    f = lambda x: "n/a" if x is None else f"{x:+.2f}"
    lo, hi = i["ci"]
    out = [f"# AI analyst evaluation: {res['scored']} incidents scored ({res['labelled']} labelled; not scored: {', '.join(res['unscored']) or 'none'})", "",
           f"**Intent agreement:** {pct(i['agree'], i['n'])}, 95% interval {100 * lo:.0f}% to {100 * hi:.0f}% (wide with so few incidents).", "",
           "| Severity against the human | AI | Rules |", "|---|---|---|",
           f"| exact | {pct(s['exact'], s['n'])} | {pct(s['rule_exact'], s['n'])} |",
           f"| within one step | {pct(s['within_one'], s['n'])} | {pct(s['rule_within_one'], s['n'])} |",
           f"| average error (+ = too high) | {f(s['bias_ai'])} | {f(s['bias_rule'])} |",
           f"| average size of error | {f(s['mae_ai']).lstrip('+')} | {f(s['mae_rule']).lstrip('+')} |", "",
           f"Closer to the human: AI {s['closer'].get('ai', 0)}, rules {s['closer'].get('rules', 0)}, tie {s['closer'].get('tie', 0)}.", "",
           f"**Needs a human:** agree {pct(h['agree'], h['n'])}. **Missed** (the human wanted to look, the AI said no): {len(h['missed'])} {h['missed'] or ''}. "
           f"**Extra** (the AI asked for a human, the human did not): {len(h['extra'])} {h['extra'] or ''}.", "",
           f"**Overconfident** (high confidence, different intent): {len(res['overconfident'])} {res['overconfident'] or ''}", "",
           "## Disagreements", "", "| Id | Rule | Human (intent, severity, human?) | AI (intent, severity, human?, confidence) | Human comment |", "|---|---|---|---|---|"]
    for r in res["rows"]:
        a, hu = r["ai"], r["h"]
        if hu["intent"] != a["intent"] or hu["severity"] != a.get("suggested_severity") or hu["needs_human"] != a["needs_human"]:
            out.append(f"| {r['id']} | {r['rule']} | {hu['intent']}, {hu['severity']}, {'yes' if hu['needs_human'] else 'no'} | "
                       f"{a['intent']}, {a.get('suggested_severity')}, {'yes' if a['needs_human'] else 'no'}, {a.get('confidence')} | {hu['comment']} |")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", required=True)
    ap.add_argument("--selection", required=True)
    ap.add_argument("--notes", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    res = score(load_labels(Path(a.labels)), json.loads(Path(a.selection).read_text(encoding="utf-8")),
                json.loads(Path(a.notes).read_text(encoding="utf-8")))
    report = render(res)
    if a.out:
        Path(a.out).write_text(report, encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
