"""Run the AI analyst on a fixed list of incidents and print the notes as JSON (docs/10 section 8, step 3).

Runs inside the triage container (it has the key, the model client and honeypot/soc/triage.py), with the same prompt, tools
and settings as the live analyst, on incidents chosen by make_sheet.py, open or not. It reads the database read-only and
writes nothing there. It has its own cap on model calls, so it cannot use up the live analyst's daily budget, and it counts
tokens so the cost is known.

    docker compose run --rm -T -e PYTHONPATH=/app -v /tmp/evalrun:/eval:ro triage python /eval/run_notes.py /eval/selection.json > notes.json
"""
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import triage

PRICE_IN, PRICE_OUT = 4 / 1e6, 20 / 1e6  # Opus 5.5 list prices in USD per token, the same as in docs/10 section 6


class Metered:
    """Wraps the model client: counts calls and tokens and refuses to go past max_calls."""

    def __init__(self, client, max_calls: int):
        self.client, self.max_calls, self.calls, self.tokens_in, self.tokens_out = client, max_calls, 0, 0, 0
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        if self.calls >= self.max_calls:
            raise RuntimeError("call cap reached")
        self.calls += 1
        resp = self.client.beta.messages.create(**kwargs)
        usage = getattr(resp, "usage", None)
        self.tokens_in += getattr(usage, "input_tokens", 0) or 0
        self.tokens_out += getattr(usage, "output_tokens", 0) or 0
        return resp

    @property
    def cost(self) -> float:
        return self.tokens_in * PRICE_IN + self.tokens_out * PRICE_OUT


def run(client, db, uids: list[str], max_calls: int = 100):
    uri = Path(db).as_uri() + "?mode=ro"
    reader, ro = sqlite3.connect(uri, uri=True), sqlite3.connect(uri, uri=True)  # reader: rows as dicts; ro: what the agent's tools use
    reader.row_factory = sqlite3.Row
    metered, notes, now = Metered(client, max_calls), {}, datetime.now(timezone.utc).strftime(triage.FMT)
    for uid in uids:
        row = reader.execute("SELECT * FROM incidents WHERE uid = ?", (uid,)).fetchone()
        if row is None:  # incidents are deleted after 30 days
            notes[uid] = {"status": "error", "error": "incident no longer exists"}
        else:
            inc = dict(row)
            alerts = [dict(r) for r in reader.execute("SELECT * FROM alerts WHERE incident_id = ? ORDER BY first_seen", (inc["id"],))]
            try:
                note = triage.investigate(metered, ro, inc, triage.facts(inc, alerts), lambda: None)
                notes[uid] = {**note, "at": now, "events": inc["event_count"]}
            except Exception as err:
                notes[uid] = {"status": "error", "error": f"{type(err).__name__}: {err}"[:200]}
        print(f"{uid}: {notes[uid]['status']} ({metered.calls} calls so far)", file=sys.stderr, flush=True)
    return notes, metered


def main():
    selection = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    import anthropic
    notes, metered = run(anthropic.Anthropic(max_retries=2, timeout=120), "/data/tracker.db", [s["uid"] for s in selection])
    print(f"model calls {metered.calls}, tokens in {metered.tokens_in:,} out {metered.tokens_out:,}, "
          f"estimated cost {metered.cost:.2f} USD at list prices", file=sys.stderr)
    print(json.dumps(notes, indent=1, ensure_ascii=True))


if __name__ == "__main__":
    main()
