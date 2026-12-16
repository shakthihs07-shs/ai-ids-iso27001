"""Blind labelling sheet for the AI analyst evaluation (docs/10 section 8).

Picks about 30 Medium-or-higher incidents from the live API, spread evenly over the rule types so that no single rule
type dominates, and writes an Excel sheet showing the facts the AI analyst saw about each one: not its note, and not
the rules' severity or levels, so the labeller cannot copy either. The operator labels intent, severity and whether a
human should look. selection.json (kept apart from the sheet) maps the sheet's ids back to incidents.

    python grc/evaluation/make_sheet.py --out incident-labels.xlsx --selection selection.json
"""
import argparse
import json
import random
import sys
import urllib.request
from collections import Counter
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.worksheet.datavalidation import DataValidation

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "honeypot" / "soc"))
import triage  # noqa: E402  (sanitize(): the labeller sees what the model saw)

API = "https://152-70-6-78.sslip.io"
INTENTS = triage.INTENTS
INTENT_HELP = {
    "credential_guessing": "trying passwords or many usernames against a login",
    "reconnaissance": "looking for what exists: scanning, probing for files or services, without trying to break in",
    "exploit_attempt": "sending a request that tries to exploit a known weakness or run code",
    "ai_infrastructure_hunting": "looking for AI tools, model servers or AI-related accounts",
    "multi_stage_intrusion": "several different steps from one source: recon, then guessing, then exploiting",
    "benign_or_research_scanner": "internet-wide research scanning with no sign of an attack",
    "unclear": "the facts do not support a judgement",
}
SEVERITY_HELP = [
    (1, "Informational", "background noise; nobody should act"),
    (2, "Low", "commodity scanning or password guessing that every internet host sees"),
    (3, "Medium", "repeated or specific enough that an analyst should take a look"),
    (4, "High", "an active exploitation attempt, a code download or run, or a sustained campaign"),
    (5, "Critical", "signs of an actual compromise"),
]


def rule_of(inc: dict) -> str:
    return inc["title"].split(" from ")[0].split(" on ")[0]


def select(pool: list[dict], n: int = 30, seed: int = 1) -> list[dict]:
    """About n incidents, taken in turn from each rule type so rare types are not drowned out; repeatable."""
    rng, groups = random.Random(seed), {}
    for inc in sorted(pool, key=lambda i: i["uid"]):
        groups.setdefault(rule_of(inc), []).append(inc)
    for g in groups.values():
        rng.shuffle(g)
    chosen = []
    while len(chosen) < min(n, len(pool)):
        for name in sorted(groups):
            if groups[name] and len(chosen) < n:
                chosen.append(groups[name].pop())
    rng.shuffle(chosen)
    return chosen


def facts_text(inc: dict) -> str:
    """What the AI analyst was given, in words: no rule levels, no severity."""
    per_rule: dict[str, list[int]] = {}
    for a in inc["alerts"]:
        row = per_rule.setdefault(a["rule_title"], [0, 0])
        row[0] += 1
        row[1] += a["count"]
    samples = {"usernames": Counter(), "paths": Counter(), "commands": Counter()}
    for a in inc["alerts"]:
        for field, key in (("username", "usernames"), ("path", "paths"), ("command", "commands")):
            samples[key].update({v: n for v, n in a["samples"].get(field, [])})
    lines = [f"Source: {inc['src'] or 'sensor-wide'} ({inc['country'] or 'unknown country'})",
             f"Active: {inc['start_time']} to {inc['end_time']} UTC",
             f"Events: {inc['event_count']:,} in {inc['alert_count']} alert window(s)",
             "Detection rules that fired: " + "; ".join(f"{t} ({w} window(s), {n:,} events)" for t, (w, n) in per_rule.items()),
             "MITRE tactics: " + (", ".join(inc["tactics"] or []) or "none") + " | techniques: " + (", ".join(inc["techniques"] or []) or "none")]
    for key, counter in samples.items():
        if counter:
            lines.append(f"Typed by the attacker, {key}, most frequent first: "
                         + "  |  ".join(f"{triage.sanitize(v)} (x{n})" for v, n in counter.most_common(8)))
    return "\n".join(lines)


def build_workbook(items: list[dict], path: Path):
    """items: [{'id': 'EV01', 'uid': 'INC-...', 'facts': '...'}]. Label columns have drop-down lists."""
    wb = Workbook()
    ins = wb.active
    ins.title = "Read me"
    text = ["Blind labelling of incidents (about 20 minutes)", "",
            "For each incident on the 'Label these' sheet, read the facts and fill the four yellow columns. Do not look at the",
            "AI notes or at the console's severity first: the point is your own independent judgement.", "",
            "Imagine you run a real network exposed like this honeypot (SSH, remote desktop, web login, databases, Redis).", "",
            "Intent: pick the closest one."] + [f"  {k}: {v}" for k, v in INTENT_HELP.items()] + ["",
            "Severity 1 to 5 (how serious it is for that real network):"] + [f"  {n} {name}: {desc}" for n, name, desc in SEVERITY_HELP] + ["",
            "Needs a human: yes if you would want an analyst to look at it today, no if it can be ignored or handled automatically.", "",
            "The AI could also look up the source's history and earlier incidents; you only see the facts below.",
            "Unsure? Say 'unclear' and leave a comment. Save the file and tell me where it is."]
    for i, line in enumerate(text, 1):
        ins.cell(i, 1, line).font = Font(bold=(i == 1), size=14 if i == 1 else 11)
    ins.column_dimensions["A"].width = 120

    ws = wb.create_sheet("Label these")
    head = ["Id", "Facts", "Intent", "Severity (1-5)", "Needs a human?", "Comment (optional)", "uid"]
    for c, h in enumerate(head, 1):
        cell = ws.cell(1, c, h)
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="FFE699" if 3 <= c <= 6 else "D9D9D9")
    for r, it in enumerate(items, 2):
        ws.cell(r, 1, it["id"]).alignment = Alignment(vertical="top")
        facts = ws.cell(r, 2, it["facts"])
        facts.alignment = Alignment(wrap_text=True, vertical="top")
        ws.cell(r, 7, it["uid"])
        ws.row_dimensions[r].height = max(60, 15 * (it["facts"].count("\n") + 1 + sum(len(x) // 100 for x in it["facts"].split("\n"))))
        for c in range(3, 7):
            ws.cell(r, c).fill = PatternFill("solid", fgColor="FFF2CC")
            ws.cell(r, c).alignment = Alignment(vertical="top", wrap_text=True)
    for col, w in zip("ABCDEFG", (7, 100, 26, 14, 16, 36, 14)):
        ws.column_dimensions[col].width = w
    ws.column_dimensions["G"].hidden = True
    ws.freeze_panes = "C2"
    last = len(items) + 1
    for col, options in (("C", INTENTS), ("D", ["1", "2", "3", "4", "5"]), ("E", ["yes", "no"])):
        dv = DataValidation(type="list", formula1='"' + ",".join(options) + '"', allow_blank=True, showErrorMessage=True)
        ws.add_data_validation(dv)
        dv.add(f"{col}2:{col}{last}")
    wb.save(path)


def fetch(path: str):
    return json.load(urllib.request.urlopen(API + path, timeout=60))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="incident-labels.xlsx")
    ap.add_argument("--selection", default="selection.json")
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    pool = fetch("/api/incidents?status=all&min_severity=3&limit=200")
    chosen = select(pool, a.n, a.seed)
    items, selection = [], []
    for i, inc in enumerate(chosen, 1):
        detail = fetch(f"/api/incidents/{inc['uid']}")
        items.append({"id": f"EV{i:02d}", "uid": inc["uid"], "facts": facts_text(detail)})
        selection.append({"id": f"EV{i:02d}", "uid": inc["uid"], "rule": rule_of(inc), "rule_severity_id": inc["severity_id"], "events": inc["event_count"]})
    build_workbook(items, Path(a.out))
    Path(a.selection).write_text(json.dumps(selection, indent=1), encoding="utf-8")
    print(f"{len(items)} incidents -> {a.out}; selection -> {a.selection}")
    print(Counter(s["rule"] for s in selection).most_common())


if __name__ == "__main__":
    main()
