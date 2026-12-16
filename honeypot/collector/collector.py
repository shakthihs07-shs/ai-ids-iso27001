"""Honeypot collector: turns OpenCanary events into privacy-safe, ATT&CK-mapped records and serves them.

  GET /api/health      liveness and the time of the last event; ?fresh=N answers 503 if none in N seconds
  GET /api/events      latest events, newest first (?limit=, ?before_id=)
  GET /api/stats       counts for the last ?hours= (default 24): services, techniques, countries, hours,
                       usernames tried, web paths probed, distinct sources
  GET /api/stream      server-sent events: every new event as it is stored
  GET /api/incidents   SOC incident queue, newest activity first (?status=open|all, ?min_severity=1-5, ?limit=)
  GET /api/incidents/{uid}  one incident with its alert timeline
  GET /api/soc         SOC summary for the last ?hours=: incidents by severity and rule, engine freshness
                       (?fresh=N answers 503 when the engine has not run for N seconds)

Everything an attacker sends is hostile input: it is length-capped and stripped of control characters
here, and escaped by the page. Privacy (IP addresses are personal data under GDPR): the full address
is used once, in memory, for the country lookup and a daily keyed hash that counts distinct sources;
only the country, the address with its last part removed and that hash are stored. Passwords are never
stored. Events are deleted after RETENTION_DAYS.
"""
import asyncio
import bisect
import csv
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

LOG = Path(os.environ.get("OPENCANARY_LOG", "/var/log/opencanary/opencanary.log"))
DB = Path(os.environ.get("TRACKER_DB", "/data/tracker.db"))
GEO = Path(os.environ.get("GEO_DB", "/app/dbip-country-lite.csv.gz"))
RETENTION_DAYS = int(os.environ.get("RETENTION_DAYS", "30"))
MAX_STREAMS = 100
CACHE_SCALE = float(os.environ.get("STATS_CACHE_SCALE", "1"))  # 0 in CI: answers are always recomputed after the first

BRUTE, SCAN, VULN, EXPLOIT = "T1110 Brute Force", "T1595 Active Scanning", "T1595.002 Vulnerability Scanning", "T1190 Exploit Public-Facing Application"
# OpenCanary logtype -> (service, what happened, ATT&CK technique); 1000-1006 are OpenCanary's own messages
EVENTS = {
    2000: ("FTP", "login attempt", BRUTE), 2001: ("FTP", "connection", SCAN),
    3000: ("HTTP", "request", None), 3001: ("HTTP", "login attempt", BRUTE),
    3002: ("HTTP", "request", SCAN), 3003: ("HTTP", "request", SCAN),
    4000: ("SSH", "connection", SCAN), 4001: ("SSH", "handshake", SCAN), 4002: ("SSH", "login attempt", BRUTE),
    5001: ("Port scan", "scan", "T1046 Network Service Discovery"), 5002: ("Port scan", "OS fingerprint", "T1046 Network Service Discovery"),
    5003: ("Port scan", "scan", "T1046 Network Service Discovery"), 5004: ("Port scan", "scan", "T1046 Network Service Discovery"),
    5005: ("Port scan", "scan", "T1046 Network Service Discovery"),
    6001: ("Telnet", "login attempt", BRUTE), 6002: ("Telnet", "connection", SCAN),
    7001: ("HTTP proxy", "login attempt", BRUTE),
    8001: ("MySQL", "login attempt", BRUTE), 9003: ("MySQL", "connection", SCAN),
    9001: ("MSSQL", "login attempt", BRUTE), 9002: ("MSSQL", "login attempt", BRUTE),
    10001: ("TFTP", "file request", "T1105 Ingress Tool Transfer"),
    11001: ("NTP", "monlist query", "T1498.002 Reflection Amplification"),
    12001: ("VNC", "login attempt", BRUTE),
    13001: ("SNMP", "query", "T1602.001 SNMP (MIB Dump)"),
    14001: ("RDP", "login attempt", BRUTE),
    15001: ("SIP", "request", SCAN),
    16001: ("Git", "clone request", "T1213.003 Code Repositories"),
    17001: ("Redis", "command", EXPLOIT),
    18001: ("TCP", "connection", SCAN), 18002: ("TCP", "connection", SCAN), 18003: ("TCP", "data", SCAN),
    18004: ("TCP", "data", SCAN), 18005: ("TCP", "data", SCAN),
    20001: ("MongoDB", "login attempt", BRUTE),
}
# Web paths that try to exploit something (traversal, injection, known router/framework bugs), not just look
EXPLOIT_PATH = re.compile(r"\.\./|%2e%2e|/etc/passwd|\$\{jndi|cmd=|exec=|;\s*(wget|curl|sh)\b|\b(wget|curl)\s+http|<script|"
                          r"union\s+(all\s+)?select|eval-stdin|/boaform|/hnap1|/cgi-bin/.*\.(sh|cgi)|shell\?|/goform/|"
                          r"/setup\.cgi|/vendor/phpunit|/actuator/gateway|think\\app|invokefunction", re.I)
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean(value, limit):
    """Hostile text from the network: printable only, capped."""
    s = CONTROL.sub("", str(value))
    return s[:limit] + ("…" if len(s) > limit else "")


def mask_ip(ip: ipaddress._BaseAddress) -> str:
    """The address with its host part removed: 203.0.113.x, or the /48 prefix for IPv6."""
    if ip.version == 4:
        return ".".join(str(ip).split(".")[:3]) + ".x"
    return str(ipaddress.ip_network(f"{ip}/48", strict=False).network_address).rstrip(":") + "::/48"


def web_technique(path: str) -> str:
    if EXPLOIT_PATH.search(path):
        return EXPLOIT
    return SCAN if path in ("", "/", "/index.html") else VULN  # OpenCanary redirects / to /index.html


class Geo:
    """Country lookup from DB-IP's free IP-to-Country Lite database (CC BY 4.0): sorted ranges + bisect."""

    def __init__(self, path: Path):
        self.ranges = {4: ([], [], []), 6: ([], [], [])}
        if not path.exists():
            return
        with gzip.open(path, "rt", newline="") as f:
            for start, end, country in csv.reader(f):
                a, b = ipaddress.ip_address(start), ipaddress.ip_address(end)
                starts, ends, countries = self.ranges[a.version]
                starts.append(int(a)); ends.append(int(b)); countries.append(country)

    def country(self, ip: ipaddress._BaseAddress) -> str:
        starts, ends, countries = self.ranges[ip.version]
        i = bisect.bisect_right(starts, int(ip)) - 1
        return countries[i] if i >= 0 and int(ip) <= ends[i] else "ZZ"


class DailyHasher:
    """Keyed hash of the source address, with a random key per UTC day that is never written to disk:
    distinct sources can be counted within a day, but a stored hash cannot be turned back into an address."""

    def __init__(self):
        self.day, self.key = None, b""

    def __call__(self, ip: str, day: str) -> str:
        if day != self.day:
            self.day, self.key = day, secrets.token_bytes(32)
        return hmac.new(self.key, ip.encode(), hashlib.sha256).hexdigest()[:16]


def parse_event(line: str, geo: Geo, hasher: DailyHasher) -> dict | None:
    """One OpenCanary JSON log line -> a record that is safe to store and publish, or None to skip."""
    try:
        e = json.loads(line)
        kind = EVENTS.get(int(e.get("logtype", 0)))
        ip = ipaddress.ip_address(str(e.get("src_host", "")).strip())
    except (ValueError, TypeError, AttributeError):
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if kind is None or not ip.is_global:
        return None
    service, action, technique = kind
    data = e.get("logdata") if isinstance(e.get("logdata"), dict) else {}
    try:
        ts = datetime.strptime(str(e.get("utc_time")), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
    except ValueError:
        ts = datetime.now(timezone.utc)
    detail = {}
    if "USERNAME" in data:
        detail["username"] = clean(data["USERNAME"], 64)
    if "PATH" in data:
        detail["path"] = clean(data["PATH"], 160)
    if "USERAGENT" in data:
        detail["useragent"] = clean(data["USERAGENT"], 160)
    if "CMD" in data:
        detail["command"] = clean(data["CMD"], 80)
    if "FILENAME" in data:
        detail["filename"] = clean(data["FILENAME"], 120)
    if service == "HTTP" and technique is None:
        technique = web_technique(detail.get("path", ""))
    try:
        port = int(e.get("dst_port", -1))
    except (TypeError, ValueError):
        port = -1
    return {"ts": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "service": service, "port": port, "action": action,
            "technique": technique, "country": geo.country(ip), "src": mask_ip(ip),
            "src_hash": hasher(str(ip), ts.strftime("%Y-%m-%d")), "detail": json.dumps(detail, ensure_ascii=False)}


# ---------------------------------------------------------------- storage
SCHEMA = """CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts TEXT NOT NULL, service TEXT, port INTEGER,
            action TEXT, technique TEXT, country TEXT, src TEXT, src_hash TEXT, detail TEXT);
            CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
            CREATE TABLE IF NOT EXISTS cursor (id INTEGER PRIMARY KEY CHECK (id = 1), inode INTEGER, pos INTEGER);
            CREATE TABLE IF NOT EXISTS shadow (id INTEGER PRIMARY KEY, ts TEXT NOT NULL, service TEXT, port INTEGER,
            packets INTEGER, duration_s REAL, supervised REAL, anomaly INTEGER, decision TEXT);
            CREATE INDEX IF NOT EXISTS shadow_ts ON shadow(ts);
            CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, rule_id TEXT, rule_title TEXT, level TEXT,
            group_key TEXT, bucket TEXT, first_seen TEXT, last_seen TEXT, count INTEGER, distinct_count INTEGER,
            samples TEXT, tactics TEXT, techniques TEXT, response TEXT, created_time TEXT, incident_id INTEGER,
            UNIQUE (rule_id, group_key, bucket));
            CREATE INDEX IF NOT EXISTS alerts_incident ON alerts(incident_id);
            CREATE INDEX IF NOT EXISTS alerts_bucket ON alerts(bucket);
            CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY, uid TEXT UNIQUE, title TEXT, severity_id INTEGER,
            severity TEXT, status TEXT, status_id INTEGER, status_detail TEXT, group_key TEXT, src TEXT, country TEXT,
            start_time TEXT, end_time TEXT, event_count INTEGER, alert_count INTEGER, rules TEXT, tactics TEXT,
            techniques TEXT, summary TEXT, analysis TEXT, created_time TEXT, modified_time TEXT);
            CREATE INDEX IF NOT EXISTS incidents_group ON incidents(group_key, end_time);
            CREATE INDEX IF NOT EXISTS incidents_end ON incidents(end_time);
            CREATE TABLE IF NOT EXISTS soc_state (key TEXT PRIMARY KEY, value TEXT);"""
# shadow: written hourly by shadow/score.py; alerts, incidents, soc_state: written by soc/engine.py (docs/10)
COLUMNS = ("ts", "service", "port", "action", "technique", "country", "src", "src_hash", "detail")


def connect(path: Path = DB) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=30)  # the SOC engine writes too
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    if "response" not in {r[1] for r in con.execute("PRAGMA table_info(alerts)")}:  # alerts table from before docs/10 part 2
        con.execute("ALTER TABLE alerts ADD COLUMN response TEXT")
    return con


def store(con: sqlite3.Connection, rec: dict):
    con.execute(f"INSERT INTO events ({','.join(COLUMNS)}) VALUES ({','.join('?' * len(COLUMNS))})", [rec[c] for c in COLUMNS])


def save(con: sqlite3.Connection, rec: dict | None, cursor: dict):
    """Store an event (if any) and the log position after it in one transaction: a restart neither repeats nor skips."""
    con.execute("BEGIN")
    if rec:
        store(con, rec)
    con.execute("INSERT OR REPLACE INTO cursor VALUES (1, ?, ?)", (cursor["inode"], cursor["pos"]))
    con.execute("COMMIT")


def purge(con: sqlite3.Connection, days: int = RETENTION_DAYS):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    con.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
    con.execute("DELETE FROM shadow WHERE ts < ?", (cutoff,))
    con.execute("DELETE FROM alerts WHERE last_seen < ?", (cutoff,))
    con.execute("DELETE FROM incidents WHERE end_time < ?", (cutoff,))


def public(row: sqlite3.Row) -> dict:
    """What the API shows: everything stored except the source hash."""
    return {"id": row["id"], "ts": row["ts"], "service": row["service"], "port": row["port"], "action": row["action"],
            "technique": row["technique"], "country": row["country"], "src": row["src"], **json.loads(row["detail"] or "{}")}


def stats(con: sqlite3.Connection, hours: int) -> dict:
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    q = lambda sql, *a: con.execute(sql, (since, *a)).fetchall()
    top = lambda col, n: [{"key": r[0], "count": r[1]} for r in
                          q(f"SELECT {col}, COUNT(*) c FROM events WHERE ts >= ? GROUP BY 1 ORDER BY c DESC LIMIT ?", n)]
    detail = lambda key, n: [{"key": r[0], "count": r[1]} for r in
                             q(f"SELECT json_extract(detail, '$.{key}') k, COUNT(*) c FROM events WHERE ts >= ? AND k IS NOT NULL "
                               "AND k != '' GROUP BY 1 ORDER BY c DESC LIMIT ?", n)]
    total, sources, countries = q("SELECT COUNT(*), COUNT(DISTINCT src_hash), COUNT(DISTINCT country) FROM events WHERE ts >= ?")[0]
    first = con.execute("SELECT MIN(ts), MAX(ts) FROM events").fetchone()
    return {"hours": hours, "events": total, "distinct_sources": sources, "countries": countries,
            "login_attempts": q("SELECT COUNT(*) FROM events WHERE ts >= ? AND action = 'login attempt'")[0][0],
            "by_service": top("service", 20), "by_technique": top("technique", 20), "by_country": top("country", 15),
            "by_hour": [{"key": r[0], "count": r[1]} for r in
                        q("SELECT substr(ts, 1, 13) h, COUNT(*) FROM events WHERE ts >= ? GROUP BY 1 ORDER BY 1")],
            "usernames": detail("username", 12), "paths": detail("path", 12),
            "first_event": first[0], "last_event": first[1], "retention_days": RETENTION_DAYS}


def shadow_stats(con: sqlite3.Connection, hours: int) -> dict:
    """What the detector would have decided about the real attacks it saw in shadow mode (it decides nothing)."""
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = con.execute("SELECT service, decision, COUNT(*) FROM shadow WHERE ts >= ? GROUP BY 1, 2", (since,)).fetchall()
    by_service: dict[str, dict] = {}
    for service, decision, n in rows:
        by_service.setdefault(service, {"ALERT": 0, "REVIEW": 0, "ALLOW": 0})[decision] = n
    total = {d: sum(s[d] for s in by_service.values()) for d in ("ALERT", "REVIEW", "ALLOW")}
    flows = sum(total.values())
    return {"hours": hours, "flows": flows, "decisions": total,
            "flagged_share": (total["ALERT"] + total["REVIEW"]) / flows if flows else None,
            "by_service": sorted(({"key": k, **v, "flows": sum(v.values())} for k, v in by_service.items()),
                                 key=lambda s: -s["flows"]),
            "last_scored": con.execute("SELECT MAX(ts) FROM shadow").fetchone()[0]}


INCIDENT_JSON = ("rules", "tactics", "techniques", "analysis")


def incident(row: sqlite3.Row) -> dict:
    d = dict(row)
    d.pop("group_key"); d.pop("id")
    return {**d, **{k: json.loads(d[k]) if d[k] else None for k in INCIDENT_JSON}}


def soc_stats(con: sqlite3.Connection, hours: int) -> dict:
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    q = lambda sql, *a: con.execute(sql, (since, *a)).fetchall()
    state = dict(con.execute("SELECT key, value FROM soc_state").fetchall())
    last = state.get("last_run")
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(last.replace("Z", "+00:00"))).total_seconds() if last else None
    injection = q("SELECT COALESCE(SUM(count), 0) FROM alerts WHERE last_seen >= ? AND rule_id = ?", PROMPT_INJECTION_RULE)[0][0]
    return {"hours": hours, "last_run": last, "engine_age_seconds": None if age is None else int(age),
            "incidents": q("SELECT COUNT(*) FROM incidents WHERE end_time >= ?")[0][0],
            "open": con.execute("SELECT COUNT(*) FROM incidents WHERE status_id < 4").fetchone()[0],
            "by_severity": [{"key": r[0], "severity_id": r[1], "count": r[2]} for r in
                            q("SELECT severity, severity_id, COUNT(*) FROM incidents WHERE end_time >= ? GROUP BY 1, 2 ORDER BY 2 DESC")],
            "by_rule": [{"key": r[0], "level": r[1], "alerts": r[2], "events": r[3]} for r in
                        q("SELECT rule_title, level, COUNT(*), SUM(count) FROM alerts WHERE last_seen >= ? GROUP BY 1, 2 ORDER BY 3 DESC")],
            "prompt_injection_events": injection,
            # first event of an alert's window to the alert, for attacks after the engine started (not backfill)
            "detection_delay_seconds": q("SELECT CAST(AVG(strftime('%s', created_time) - strftime('%s', first_seen)) AS INTEGER) "
                                         "FROM alerts WHERE first_seen >= ? AND first_seen >= ?", state.get("first_run", "9"))[0][0]}


PROMPT_INJECTION_RULE = "e098ea4e-2204-4f0c-bc00-db8f3e54074b"  # soc/rules/prompt_injection.yml


# ---------------------------------------------------------------- log follower
def follow(path: Path, stop: threading.Event, cursor: dict | None = None):
    """Yield new lines as OpenCanary appends them; reopen when the log is rotated or truncated.
    cursor ({inode, pos}) is kept at the end of the last yielded line, and reading resumes there if it names this file."""
    cursor = {} if cursor is None else cursor
    f, inode = None, None
    while not stop.is_set():
        try:
            st = path.stat()
            if f is None or st.st_ino != inode or st.st_size < f.tell():
                if f:
                    f.close()
                f, inode = path.open("rb"), st.st_ino
                if cursor.get("inode") == inode and cursor.get("pos", 0) <= st.st_size:
                    f.seek(cursor["pos"])
            pos = f.tell()
            line = f.readline()
            if line.endswith(b"\n"):
                cursor.update(inode=inode, pos=f.tell())
                yield line.decode("utf-8", errors="replace")
                continue
            f.seek(pos)  # nothing new, or a half-written line: read it again once it is complete
        except FileNotFoundError:
            pass
        stop.wait(0.5)


def ingest_forever(con: sqlite3.Connection, stop: threading.Event):
    geo, hasher, last_purge = Geo(GEO), DailyHasher(), 0.0
    row = con.execute("SELECT inode, pos FROM cursor").fetchone()
    cursor = {"inode": row[0], "pos": row[1]} if row else {}
    for line in follow(LOG, stop, cursor):
        save(con, parse_event(line, geo, hasher), cursor)
        if time.time() - last_purge > 3600:
            purge(con); last_purge = time.time()


# ---------------------------------------------------------------- API
class Busy(Exception):
    pass


class Cache:
    """Answers every visitor shares. The statistics scan up to a million rows, which takes seconds on this VM, so:
    one slow query at a time, a stale answer is served while a fresh one is computed in the background, and a
    request that would have to wait too long gets 503 instead of piling up (docs/06 INC-10)."""

    def __init__(self, ttl: float, wait: float = 20):
        self.ttl, self.wait, self.items, self.refreshing = ttl, wait, {}, set()
        self.lock, self.heavy = threading.Lock(), threading.Semaphore(1)

    def _fresh(self, key):
        hit = self.items.get(key)
        return hit if hit and time.monotonic() < hit[0] else None  # hit[0]: when this answer goes stale

    def _compute(self, key, compute, wait, ttl):
        if not self.heavy.acquire(timeout=wait):
            raise Busy
        try:
            with self.lock:
                hit = self._fresh(key)
            if hit:  # another request computed it while this one waited
                return hit[1]
            value = compute()
            with self.lock:
                self.items[key] = (time.monotonic() + ttl, value)
            return value
        finally:
            self.heavy.release()

    def _refresh(self, key, compute, ttl):
        try:
            self._compute(key, compute, 600, ttl)
        except Exception:
            pass  # the stale answer stays; the next request tries again
        finally:
            with self.lock:
                self.refreshing.discard(key)

    def get(self, key, compute, ttl=None):
        ttl = self.ttl if ttl is None else ttl
        with self.lock:
            hit = self.items.get(key)
            if hit and self._fresh(key):
                return hit[1]
            if hit and time.monotonic() - hit[0] < 2 * max(ttl, 60):  # stale, but only just: serve it, refresh behind it
                if key not in self.refreshing:
                    self.refreshing.add(key)
                    threading.Thread(target=self._refresh, args=(key, compute, ttl), daemon=True).start()
                return hit[1]
        return self._compute(key, compute, self.wait, ttl)  # nothing cached, or too old to show (INC-11): this request pays


def create_app(con: sqlite3.Connection | None = None, ingest: bool = True):
    from contextlib import asynccontextmanager

    from fastapi import FastAPI, HTTPException, Query
    from fastapi.responses import StreamingResponse

    con = con or connect()
    state = {"streams": 0, "stop": threading.Event()}
    path = con.execute("PRAGMA database_list").fetchone()[2]
    cache = Cache(ttl=120)

    def open_ro() -> sqlite3.Connection:
        """Every request reads through its own connection: one slow query never makes another request wait
        (a shared connection serialises all of them, and the live feed ran on it inside the event loop)."""
        c = sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True, check_same_thread=False, timeout=30)
        c.row_factory = sqlite3.Row
        return c

    def read(fn):
        c = open_ro()
        try:
            return fn(c)
        finally:
            c.close()

    def cached(key, fn):
        try:  # long ranges change slowly and cost minutes to compute: 7 min for 24 h, 19 min for 7 days, 65 min for 30 days
            return cache.get(key, lambda: read(fn), ttl=(300 + 5 * key[1]) * CACHE_SCALE)
        except Busy:
            raise HTTPException(503, "busy computing statistics, try again shortly")

    def warm():  # the first visitor after a restart should not wait for the statistics
        for hours in (24, 168, 720):
            for name, fn in (("stats", stats), ("shadow", shadow_stats)):
                try:
                    cached((name, hours), lambda c, fn=fn, h=hours: fn(c, h))
                except HTTPException:
                    pass
        while not state["stop"].wait(540):  # then keep the default view fresh, so it is never more than ~10 minutes old
            for name, fn in (("stats", stats), ("shadow", shadow_stats)):
                try:
                    cached((name, 24), lambda c, fn=fn: fn(c, 24))
                except HTTPException:
                    pass

    @asynccontextmanager
    async def lifespan(app):
        if ingest:
            threading.Thread(target=ingest_forever, args=(connect(), state["stop"]), daemon=True).start()
            threading.Thread(target=warm, daemon=True).start()
        yield
        state["stop"].set()

    app = FastAPI(title="Honeypot attack tracker", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.api_route("/api/health", methods=["GET", "HEAD"])  # uptime monitors often use HEAD
    async def health(fresh: int | None = Query(None, ge=60, le=86400)):
        """?fresh=N: answer 503 unless an attack was logged in the last N seconds, so an external uptime monitor
        notices a honeypot that still answers but has stopped logging. Runs on the event loop, not in the worker
        pool, so it answers even when every worker is busy; it is one indexed lookup."""
        from fastapi.responses import JSONResponse
        last = read(lambda c: c.execute("SELECT MAX(ts) FROM events").fetchone()[0])
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(last.replace("Z", "+00:00"))).total_seconds() if last else None
        stale = fresh is not None and (age is None or age > fresh)
        body = {"status": "stale" if stale else "ok", "last_event": last, "age_seconds": None if age is None else int(age)}
        return JSONResponse(body, status_code=503 if stale else 200)

    @app.get("/api/events")
    def events(limit: int = Query(50, ge=1, le=200), before_id: int | None = Query(None, ge=1)):
        sql, args = "SELECT * FROM events", []
        if before_id:
            sql, args = sql + " WHERE id < ?", [before_id]
        return read(lambda c: [public(r) for r in c.execute(sql + " ORDER BY id DESC LIMIT ?", (*args, limit))])

    @app.get("/api/stats")
    def get_stats(hours: int = Query(24, ge=1, le=24 * RETENTION_DAYS)):
        return cached(("stats", hours), lambda c: stats(c, hours))

    @app.get("/api/shadow")
    def get_shadow(hours: int = Query(24, ge=1, le=24 * RETENTION_DAYS)):
        return cached(("shadow", hours), lambda c: shadow_stats(c, hours))

    @app.get("/api/incidents")
    def incidents(status: str = Query("open", pattern="^(open|all)$"), min_severity: int = Query(1, ge=1, le=5),
                  limit: int = Query(50, ge=1, le=200)):
        sql = "SELECT * FROM incidents WHERE severity_id >= ? AND title IS NOT NULL" + (" AND status_id < 4" if status == "open" else "")
        return read(lambda c: [incident(r) for r in c.execute(sql + " ORDER BY end_time DESC LIMIT ?", (min_severity, limit))])

    @app.get("/api/incidents/{uid}")
    def incident_detail(uid: str):
        def load(c):
            row = c.execute("SELECT * FROM incidents WHERE uid = ?", (uid,)).fetchone()
            if row is None:
                raise HTTPException(404, "no such incident")
            alerts = [{**{k: r[k] for k in ("rule_title", "level", "bucket", "first_seen", "last_seen", "count", "distinct_count",
                                              "response")},
                       "samples": json.loads(r["samples"]), "techniques": json.loads(r["techniques"])}
                      for r in c.execute("SELECT * FROM alerts WHERE incident_id = ? ORDER BY first_seen", (row["id"],))]
            return {**incident(row), "alerts": alerts}
        return read(load)

    @app.api_route("/api/soc", methods=["GET", "HEAD"])
    def get_soc(hours: int = Query(24, ge=1, le=24 * RETENTION_DAYS), fresh: int | None = Query(None, ge=60, le=86400)):
        from fastapi.responses import JSONResponse
        body = read(lambda c: soc_stats(c, hours))
        stale = fresh is not None and (body["engine_age_seconds"] is None or body["engine_age_seconds"] > fresh)
        return JSONResponse(body, status_code=503 if stale else 200)

    @app.get("/api/stream")
    async def stream():
        if state["streams"] >= MAX_STREAMS:
            raise HTTPException(503, "too many viewers, try again shortly")

        async def gen():
            state["streams"] += 1
            c = open_ro()  # this viewer's own connection; queries run in a worker so the event loop never waits on the disk
            try:
                last = c.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
                idle = 0
                while True:
                    rows = await asyncio.to_thread(lambda: c.execute("SELECT * FROM events WHERE id > ? ORDER BY id LIMIT 200", (last,)).fetchall())
                    for r in rows:
                        last = r["id"]
                        yield f"data: {json.dumps(public(r), ensure_ascii=False)}\n\n"
                    idle = 0 if rows else idle + 1
                    if idle >= 15:  # keep proxies from closing a quiet stream
                        yield ": keep-alive\n\n"; idle = 0
                    await asyncio.sleep(1)
            finally:
                state["streams"] -= 1
                c.close()

        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    return app


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(create_app(), host="127.0.0.1", port=int(os.environ.get("PORT", "8000")), proxy_headers=False)
