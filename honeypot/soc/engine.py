"""SOC engine: Sigma rules -> alerts -> incidents, every minute, from the collector's database (docs/10).

  rules/*.yml   Sigma rules. Supported: detection selections (a map, or a list of maps = OR) with the modifiers
                contains, startswith, endswith and re; conditions with and/or/not/parentheses; correlation rules of
                type event_count and value_count with group-by, timespan and a gte condition. Anything else is
                refused at load time, so a rule never silently means something other than it says.

Every rule is evaluated per group (the source network, or the service for shadow-mode flows) in fixed time
buckets of its timespan (one hour for single-event rules). An alert is one (rule, group, bucket) with its count,
so a source sending 100,000 attempts makes a handful of alerts, not 100,000. Alerts from the same group that
are less than INCIDENT_GAP apart form one incident. Each run recomputes the buckets of the last hour from the
events themselves, so a run that is interrupted or repeated changes nothing.

The engine only reads events and writes the alerts, incidents and soc_state tables (schema in the collector).
"""
import json
import os
import re
import sqlite3
import time
import traceback
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

DB = Path(os.environ.get("TRACKER_DB", "/data/tracker.db"))
RULES = Path(os.environ.get("SOC_RULES", Path(__file__).with_name("rules")))
INTERVAL = int(os.environ.get("SOC_INTERVAL", "60"))
BACKFILL_DAYS = int(os.environ.get("SOC_BACKFILL_DAYS", "7"))
INCIDENT_GAP = timedelta(hours=6)      # a source quiet for longer than this that comes back is a new incident
RESOLVE_AFTER = timedelta(hours=24)    # no activity for a day: the incident is resolved automatically
MAX_INCIDENT = timedelta(hours=24)     # a source that never pauses gets a new incident each day, not one that grows forever
LEVELS = ["informational", "low", "medium", "high", "critical"]   # OCSF severity_id = index + 1
SAMPLE_FIELDS = ("username", "path", "command", "useragent", "port", "country")
FMT = "%Y-%m-%dT%H:%M:%SZ"


class RuleError(ValueError):
    pass


# ---------------------------------------------------------------- Sigma (the subset above)
def _matcher(key: str, wanted):
    field, *mods = key.split("|")
    if set(mods) - {"contains", "startswith", "endswith", "re"} or len(mods) > 1:
        raise RuleError(f"unsupported modifier in {key!r}")
    values = wanted if isinstance(wanted, list) else [wanted]
    mod = mods[0] if mods else "equals"
    if mod == "re":
        pats = [re.compile(str(v)) for v in values]
        return field, lambda s: any(p.search(s) for p in pats)
    vals = [str(v).lower() for v in values]  # Sigma string matching is case-insensitive
    test = {"equals": str.__eq__, "contains": str.__contains__, "startswith": str.startswith, "endswith": str.endswith}[mod]
    return field, lambda s: any(test(s.lower(), v) for v in vals)


def _selection(spec):
    """A map: every field must match (AND). A list of maps: any map (OR)."""
    groups = spec if isinstance(spec, list) else [spec]
    if not groups or not all(isinstance(g, dict) and g for g in groups):
        raise RuleError("a selection must be a map or a list of maps")
    compiled = [[_matcher(k, v) for k, v in g.items()] for g in groups]
    return lambda ev: any(all(f in ev and test(str(ev[f])) for f, test in g) for g in compiled)


def _condition(text: str, names: set):
    """'a and not (b or c)' over selection names; only names and and/or/not/parentheses are allowed."""
    tokens = re.findall(r"\(|\)|[A-Za-z_][A-Za-z0-9_]*|\S+", text)
    for t in tokens:
        if t not in ("(", ")", "and", "or", "not") and t not in names:
            raise RuleError(f"unsupported condition token {t!r} in {text!r}")
    code = compile(" ".join(f"s[{t!r}](ev)" if t in names else t for t in tokens), "<condition>", "eval")
    return lambda s, ev: eval(code, {"__builtins__": {}}, {"s": s, "ev": ev})  # tokens checked above


def _timespan(text: str) -> int:
    m = re.fullmatch(r"(\d+)([smh])", str(text))
    if not m:
        raise RuleError(f"unsupported timespan {text!r}")
    seconds = int(m[1]) * {"s": 1, "m": 60, "h": 3600}[m[2]]
    if 3600 % seconds:
        raise RuleError("timespan must divide an hour")
    return seconds


def load_rules(folder: Path = RULES) -> list[dict]:
    """The rules that raise alerts: correlations, and detections that no correlation uses."""
    detections, correlations = {}, []
    for path in sorted(folder.glob("*.yml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if not doc:
                continue
            for key in ("title", "id", "level"):
                if key not in doc:
                    raise RuleError(f"{path.name}: missing {key}")
            uuid.UUID(doc["id"])
            if doc["level"] not in LEVELS:
                raise RuleError(f"{path.name}: unknown level {doc['level']}")
            if "correlation" in doc:
                correlations.append(doc)
                continue
            det = dict(doc["detection"])
            cond = det.pop("condition")
            sels = {name: _selection(spec) for name, spec in det.items()}
            source = doc["logsource"].get("service", "events")
            if source not in ("events", "shadow") or doc["logsource"].get("product") != "opencanary":
                raise RuleError(f"{path.name}: unsupported logsource")
            check = _condition(cond, set(sels))
            doc["_match"] = lambda ev, s=sels, c=check: c(s, ev)
            doc["_source"] = source
            detections[doc.get("name", doc["id"])] = doc
    used, rules = set(), []
    for doc in correlations:
        c = doc["correlation"]
        if c["type"] not in ("event_count", "value_count") or len(c["rules"]) != 1 or set(c["condition"]) - {"gte", "field"}:
            raise RuleError(f"{doc['title']}: unsupported correlation")
        base = detections.get(c["rules"][0])
        if base is None:
            raise RuleError(f"{doc['title']}: unknown rule {c['rules'][0]}")
        if c["type"] == "value_count" and "field" not in c["condition"]:
            raise RuleError(f"{doc['title']}: value_count needs a field")
        used.add(c["rules"][0])
        rules.append({**doc, "_match": base["_match"], "_source": base["_source"], "_group": c["group-by"],
                      "_span": _timespan(c["timespan"]), "_min": int(c["condition"]["gte"]),
                      "_distinct": c["condition"].get("field")})
    for name, doc in detections.items():
        if name not in used:
            rules.append({**doc, "_group": ["src"] if doc["_source"] == "events" else ["service"], "_span": 3600,
                          "_min": 1, "_distinct": None})
    return rules


# ---------------------------------------------------------------- alerts
def tactics_and_techniques(tags) -> tuple[list[str], list[str]]:
    tags = [str(t).lower() for t in tags or []]
    techniques = sorted(t.split(".", 1)[1].upper() for t in tags if re.fullmatch(r"(attack\.t\d{4}(\.\d{3})?|atlas\.aml-t\d{4})", t))
    tactics = sorted(t.split(".", 1)[1] for t in tags if t.startswith("attack.") and not re.fullmatch(r"attack\.t\d.*", t))
    return tactics, techniques


def read_events(con, source: str, start: str, end: str):
    if source == "shadow":
        sql = "SELECT ts, service, port, decision FROM shadow WHERE ts >= ? AND ts < ?"
        return [dict(r) for r in con.execute(sql, (start, end))]
    rows = con.execute("SELECT ts, service, port, action, technique, country, src, detail FROM events "
                       "WHERE ts >= ? AND ts < ?", (start, end))
    return [{**{k: r[k] for k in r.keys() if k != "detail"}, **json.loads(r["detail"] or "{}")} for r in rows]


def evaluate(rules: list[dict], events: dict[str, list[dict]]) -> list[dict]:
    """Alerts for every (rule, group, bucket) that meets the rule's threshold."""
    alerts = []
    for rule in rules:
        buckets: dict[tuple, dict] = {}
        span = rule["_span"]
        for ev in events[rule["_source"]]:
            if not rule["_match"](ev):
                continue
            group = "|".join(str(ev.get(g, "")) for g in rule["_group"])
            t = datetime.strptime(ev["ts"], FMT).replace(tzinfo=timezone.utc)
            start = datetime.fromtimestamp(int(t.timestamp()) // span * span, timezone.utc).strftime(FMT)
            b = buckets.setdefault((group, start), {"count": 0, "first": ev["ts"], "last": ev["ts"], "distinct": set(),
                                                    "samples": {f: Counter() for f in SAMPLE_FIELDS}})
            b["count"] += 1
            b["first"], b["last"] = min(b["first"], ev["ts"]), max(b["last"], ev["ts"])
            if rule["_distinct"]:
                b["distinct"].add(ev.get(rule["_distinct"]))
            for f in SAMPLE_FIELDS:
                if ev.get(f) not in (None, ""):
                    b["samples"][f][str(ev[f])] += 1
        tactics, techniques = tactics_and_techniques(rule.get("tags"))
        for (group, bucket), b in buckets.items():
            value = len(b["distinct"] - {None}) if rule["_distinct"] else b["count"]
            if value < rule["_min"]:
                continue
            alerts.append({"rule_id": rule["id"], "rule_title": rule["title"], "level": rule["level"], "group_key": group,
                           "bucket": bucket, "first_seen": b["first"], "last_seen": b["last"], "count": b["count"],
                           "distinct_count": len(b["distinct"] - {None}),
                           "samples": json.dumps({f: c.most_common(5) for f, c in b["samples"].items() if c}, ensure_ascii=False),
                           "tactics": json.dumps(tactics), "techniques": json.dumps(techniques),
                           "response": rule.get("response", "")})
    return alerts


# ---------------------------------------------------------------- incidents
def severity(alerts: list[dict]) -> int:
    """Highest rule level, one step up for a multi-stage attack: three or more different rules of medium or higher."""
    sid = max(LEVELS.index(a["level"]) for a in alerts) + 1
    stages = {a["rule_id"] for a in alerts if LEVELS.index(a["level"]) >= LEVELS.index("medium")}
    return min(sid + (len(stages) >= 3), 5)


def summary(inc: dict, alerts: list) -> str:
    """Plain-language summary from the alerts alone (the AI analyst may add its own, labelled as such)."""
    who = f"Network {inc['group_key']}" if inc["src"] else f"Service {inc['group_key']}"
    where = f" ({inc['country']})" if inc["country"] and inc["country"] != "ZZ" else ""
    lines = [f"{who}{where}: {inc['event_count']:,} matching events from {inc['start_time']} to {inc['end_time']} UTC."]
    by_rule: dict[str, list] = {}
    for a in alerts:
        by_rule.setdefault(a["rule_title"], []).append(a)
    for title, items in sorted(by_rule.items(), key=lambda kv: -max(LEVELS.index(a["level"]) for a in kv[1])):
        samples = Counter()
        for a in items:
            for f, pairs in json.loads(a["samples"]).items():
                if f in ("username", "path", "command"):
                    samples.update({v: n for v, n in pairs})
        top = ", ".join(v for v, _ in samples.most_common(3))
        lines.append(f"- {title}: {sum(a['count'] for a in items):,} events in {len(items)} window(s)" + (f"; e.g. {top}" if top else ""))
    return "\n".join(lines)


def build_incidents(con, alert_rows, rules_by_id: dict, now: datetime, as_of: datetime):
    """Attach alerts without an incident to an open incident of the same group, or open a new one; refresh both.
    as_of is the end of the window being processed: what counts as "a day without activity" is measured against
    it, not the real clock, so catching up on old events builds the same incidents as seeing them live."""
    touched = set()
    for a in alert_rows:
        if a["incident_id"]:
            touched.add(a["incident_id"]); continue
        seen = datetime.strptime(a["first_seen"], FMT).replace(tzinfo=timezone.utc)
        row = con.execute("SELECT id FROM incidents WHERE group_key = ? AND status_id < 4 AND end_time >= ? AND start_time >= ? "
                          "ORDER BY end_time DESC LIMIT 1",
                          (a["group_key"], (seen - INCIDENT_GAP).strftime(FMT), (seen - MAX_INCIDENT).strftime(FMT))).fetchone()
        if row:
            inc_id = row[0]
            con.execute("UPDATE incidents SET end_time = max(end_time, ?) WHERE id = ?", (a["last_seen"], inc_id))
        else:
            inc_id = con.execute("INSERT INTO incidents (uid, group_key, status, status_id, start_time, end_time, created_time) "
                                 "VALUES (?, ?, 'New', 1, ?, ?, ?)", (f"INC-{uuid.uuid4().hex[:8].upper()}", a["group_key"],
                                                                       a["first_seen"], a["last_seen"], now.strftime(FMT))).lastrowid
        con.execute("UPDATE alerts SET incident_id = ? WHERE id = ?", (inc_id, a["id"]))
        touched.add(inc_id)
    for inc_id in touched:
        alerts = [dict(r) for r in con.execute("SELECT * FROM alerts WHERE incident_id = ? ORDER BY first_seen", (inc_id,))]
        inc = dict(con.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone())
        tactics = set().union(*(json.loads(a["tactics"]) for a in alerts))
        techniques = sorted(set().union(*(json.loads(a["techniques"]) for a in alerts)))
        sid = severity(alerts)
        top = max(alerts, key=lambda a: (LEVELS.index(a["level"]), a["count"]))
        countries = Counter()
        for a in alerts:
            countries.update({v: n for v, n in json.loads(a["samples"]).get("country", [])})
        is_src = rules_by_id.get(top["rule_id"], {}).get("_source", "events") == "events"
        inc.update(title=top["rule_title"] + (f" from {inc['group_key']}" if is_src else f" on {inc['group_key']}"),
                   severity_id=sid, severity=LEVELS[sid - 1].capitalize(), src=inc["group_key"] if is_src else None,
                   country=countries.most_common(1)[0][0] if countries else None,
                   start_time=alerts[0]["first_seen"], end_time=max(a["last_seen"] for a in alerts),
                   event_count=sum(a["count"] for a in alerts), alert_count=len(alerts),
                   rules=json.dumps(sorted({a["rule_title"] for a in alerts})), tactics=json.dumps(sorted(tactics)),
                   techniques=json.dumps(techniques), modified_time=now.strftime(FMT))
        inc["summary"] = summary(inc, alerts)
        cols = ("title", "severity_id", "severity", "src", "country", "start_time", "end_time", "event_count", "alert_count",
                "rules", "tactics", "techniques", "summary", "modified_time")
        con.execute(f"UPDATE incidents SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?", [inc[c] for c in cols] + [inc_id])
    con.execute("UPDATE incidents SET status = 'Resolved', status_id = 4, status_detail = 'No activity for 24 hours', "
                "modified_time = ? WHERE status_id < 4 AND end_time < ?",
                (now.strftime(FMT), (as_of - RESOLVE_AFTER).strftime(FMT)))


# ---------------------------------------------------------------- run
def run_window(con, rules: list[dict], start: datetime, end: datetime, now: datetime):
    """Recompute every bucket in [start, end) from the events and store the result in one transaction."""
    s, e = start.strftime(FMT), end.strftime(FMT)
    events = {src: read_events(con, src, s, e) for src in ("events", "shadow")}
    alerts = evaluate(rules, events)
    con.execute("BEGIN IMMEDIATE")
    try:
        for a in alerts:
            con.execute("""INSERT INTO alerts (rule_id, rule_title, level, group_key, bucket, first_seen, last_seen, count,
                           distinct_count, samples, tactics, techniques, response, created_time)
                           VALUES (:rule_id, :rule_title, :level, :group_key, :bucket, :first_seen, :last_seen, :count,
                           :distinct_count, :samples, :tactics, :techniques, :response, :now)
                           ON CONFLICT (rule_id, group_key, bucket) DO UPDATE SET last_seen = excluded.last_seen,
                           first_seen = excluded.first_seen, count = excluded.count, distinct_count = excluded.distinct_count,
                           samples = excluded.samples, response = excluded.response,
                           rule_title = excluded.rule_title, level = excluded.level""", {**a, "now": now.strftime(FMT)})
        rows = con.execute("SELECT id, incident_id, group_key, first_seen, last_seen FROM alerts WHERE bucket >= ? ORDER BY first_seen",
                           (s,)).fetchall()
        build_incidents(con, rows, {r["id"]: r for r in rules}, now, end)
        con.execute("INSERT OR REPLACE INTO soc_state VALUES ('processed_until', ?)", (e,))
        # the real time of this window, so a long catch-up still shows the engine is alive (/api/soc?fresh=)
        con.execute("INSERT OR REPLACE INTO soc_state VALUES ('last_run', ?)", (datetime.now(timezone.utc).strftime(FMT),))
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return len(alerts)


def tick(con, rules: list[dict], now: datetime | None = None) -> int:
    """Catch up hour by hour (first start: BACKFILL_DAYS), then recompute the current and previous hour."""
    now = now or datetime.now(timezone.utc)
    # Detection delay is measured only on attacks after this: backfilled alerts are not detections
    con.execute("INSERT OR IGNORE INTO soc_state VALUES ('first_run', ?)", (now.strftime(FMT),))
    row = con.execute("SELECT value FROM soc_state WHERE key = 'processed_until'").fetchone()
    done = datetime.strptime(row[0], FMT).replace(tzinfo=timezone.utc) if row else now - timedelta(days=BACKFILL_DAYS)
    hour = (done - timedelta(hours=1)).replace(minute=0, second=0, microsecond=0)
    n = 0
    while hour < now:
        end = min(hour + timedelta(hours=1), now + timedelta(seconds=1))
        n += run_window(con, rules, hour, end, now)
        hour += timedelta(hours=1)
    return n


def connect(path: Path = DB) -> sqlite3.Connection:
    con = sqlite3.connect(path, isolation_level=None, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout = 30000")
    return con


def main():
    rules = load_rules()
    print(f"loaded {len(rules)} alerting rules", flush=True)
    while True:
        started = time.time()
        try:
            con = connect()
            n = tick(con, rules)
            con.close()
            print(f"{datetime.now(timezone.utc).strftime(FMT)} {n} alerts in {time.time() - started:.1f}s", flush=True)
        except sqlite3.OperationalError as e:  # tables not created yet (collector starting) or the database is busy
            print(f"retrying: {e}", flush=True)
        except Exception:  # last_run then stops moving, which /api/soc?fresh= and the watchdog notice
            traceback.print_exc()
        time.sleep(max(5, INTERVAL - (time.time() - started)))


if __name__ == "__main__":
    main()
