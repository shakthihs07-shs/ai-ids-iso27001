# 10 – Live SOC and AI analyst

The honeypot ([`honeypot/`](../honeypot/README.md)) receives about 20,000 attacks an hour. This part turns that
stream into what a security operations centre works with: detections, incidents, a severity, a recommended
response, and a short written assessment. It runs every minute on the same VM, and is shown live on the
[SOC console](https://shakthihs07-shs.github.io/ids-demo/soc/).

Written 2026-12-16 as the corrective action for the AI-specific parts of the risk assessment ([08](08_live_service_risk_assessment.md),
risks LR14 to LR16), the supplier register and the record of processing ([06](06_grc_evidence_pack.md)). It is a
self-assessment for a one-person research service, not a certification and not legal advice.

## 1. What it does

```mermaid
flowchart LR
  H["Honeypot events<br/>(OpenCanary, 20,000 an hour)"] --> D["Sigma rules<br/>every minute"]
  M["Shadow-mode ML flows"] --> D
  D -->|alerts per rule, source, window| I["Incidents<br/>severity, ATT&CK, response"]
  I --> A["AI analyst (Claude)<br/>Medium and above: advisory note"]
  I --> C["SOC console + API"]
  A --> C
```

| Component | File | Runs as |
|---|---|---|
| Detection engine and incident builder | [`honeypot/soc/engine.py`](../honeypot/soc/engine.py), [`rules/`](../honeypot/soc/rules) | container `soc`, **no network**, read-only file system |
| AI analyst | [`honeypot/soc/triage.py`](../honeypot/soc/triage.py) | container `triage`, the only container that reaches the internet; idle without a key |
| API | [`honeypot/collector/collector.py`](../honeypot/collector/collector.py): `/api/incidents`, `/api/incidents/{id}`, `/api/soc` | the collector, read-only connections |
| Console | [`honeypot/site/soc.html`](../honeypot/site/soc.html), `soc.js` | GitHub Pages, attacker text shown as text only |
| Self-healing | [`honeypot/watchdog.sh`](../honeypot/watchdog.sh) | cron every 5 minutes: restarts the honeypot, collector or engine if one stops |

The engine and the analyst are separate containers so that a failure, or a successful attack on the analyst's
input, cannot stop attacks being logged: the collector never depends on either.

## 2. Detection rules

Rules are written in the open **Sigma** format and run by a small engine that supports only what the rules
use (selections, `contains`/`startswith`/`endswith`/`re`, `and`/`or`/`not`, and `event_count` and `value_count`
correlations). Anything else is refused when the rules load, so a rule can never silently mean something other
than what it says. The table is generated from the rule files, and a test fails if a rule is missing from it.

| Rule | Level | Fires on | ATT&CK / ATLAS |
|---|---|---|---|
| Credential stuffing (many different usernames) | High | 10 or more different usernames within 10 minutes, from one source network | T1110.004 |
| Prompt injection text in attacker data | High | one matching event, from one source network | AML-T0051 |
| Repeated web exploit attempts | High | 3 or more events within an hour, from one source network | T1190 |
| Web request tries to download or run code | High | one matching event, from one source network | T1059, T1190 |
| Hunting for AI infrastructure | Medium | one matching event, from one source network | T1552.001, T1595.002 |
| ML detector flags attack traffic | Medium | 10 or more events within an hour, per service | none |
| Probe for configuration or secret files | Medium | one matching event, from one source network | T1552.001, T1595.003 |
| Web exploit attempt | Medium | one matching event, from one source network | T1190 |
| Command sent to the fake Redis | Low | one matching event, from one source network | T1046, T1190 |
| Database password guessing | Low | 5 or more events within 10 minutes, from one source network | T1110 |
| Reconnaissance across several services | Low | 3 or more different services within an hour, from one source network | T1046, T1595.001 |
| Remote desktop password guessing | Low | 20 or more events within 10 minutes, from one source network | T1021.001, T1110.001 |
| SSH or Telnet password guessing | Low | 10 or more events within 10 minutes, from one source network | T1110.001 |

Why some levels are low: password guessing against one service happens to every host on the internet, so on its
own it is Low and only matters as part of a larger attack. A single web probe is Medium; the first live AI notes
rated single `/boaform/` router probes lower than the old rule did, so the rule was split on
2026-12-16: one probe Medium, three or more in an hour High, and one request that downloads or runs code High.

## 3. Incidents and severity

- An **alert** is one rule, one source network and one time window, so a source sending 100,000 attempts raises a
  handful of alerts, not 100,000.
- Alerts from the same source less than 6 hours apart form one **incident**; an incident covers at most 24 hours
  (a source that never pauses gets a new one each day); it resolves after 24 hours without activity.
- **Severity** is the highest rule level, one step up when three or more different Medium-or-higher rules fire
  (a multi-stage attack). The rules decide it. Nothing else can change it, the AI analyst included.
- Recomputing is safe: each run rebuilds the last hours from the events, so a crash or a rerun changes nothing, and
  catching up on old events builds the same incidents as seeing them live (a test proves it).

## 4. The AI analyst

For every open incident rated **Medium or higher**, Claude (`claude-opus-5-5`, low effort) investigates and writes a
short note: assessment, likely intent, confidence, a suggested severity (advisory), whether a human should look, and
up to four actions for the defender of a real network. It is an **agent** in the sense that it chooses its own
lookups, and deliberately a weak one:

| Tool (read-only) | Parameter | Answers |
|---|---|---|
| `more_samples` | `username`, `path` or `command` | more of the attacker-typed text in this incident |
| `source_history` | 6, 24, 72 or 168 hours | what the rules saw from this incident's source: new, steady or escalating |
| `other_incidents_from_source` | 1, 3, 7 or 14 days | earlier incidents from the same source |
| `rule_baseline` | one rule name | how common that rule is on this honeypot over 7 days |

What it **cannot** do, by construction: take text, an address or an id as a parameter (every parameter is a fixed
choice, so there is nothing to inject into); look at any other source (the source is built into each tool); write
anything (its database connection is opened read-only); reach the internet except the model API; change a severity
or a status (it only fills a note field). It makes at most four lookups and six model calls per incident, at most
30 model calls an hour and 150 a day, and a model that never stops asking is cut off and backed off for 15 minutes.
For High and Critical incidents, and incidents longer than ten minutes, it is told to check `source_history` first.

## 5. Defences against hostile input

Everything an attacker types (usernames, web paths, commands) reaches a language model, which makes the analyst a
target for **prompt injection**. Recent research reports that even strong defences reduce, not remove, the success
rate, so the design limits the damage instead of relying on the model to resist:

| Layer | What it does | Test |
|---|---|---|
| Detect | A Sigma rule flags text that addresses an AI; the console counts these attempts | `tests/test_soc.py` |
| Replace | Text matching the same patterns is replaced by `[removed: text addressed to an AI]` before the model sees it, in the first message **and** in every lookup result; control, zero-width and bidirectional characters are removed first, so they cannot hide it; text is capped at 60 characters | `tests/test_triage.py` |
| Separate | Attacker text is sent as JSON strings under one key that the system prompt names as untrusted | `tests/test_triage.py` |
| Limit | Fixed-choice tools, read-only connection, one source, advisory output: even a fully obeyed instruction cannot delete, write, widen its view or change a severity | `test_a_model_that_obeys_an_injected_instruction...` |
| Constrain | The answer must fit a JSON schema, and is validated again: unknown values are replaced, text is capped, extra fields dropped | `test_the_answer_is_checked_again...` |
| Display | The console shows the note as text, never as page code | `honeypot/site/soc.js` |

The test with a model that **fully obeys** an injected instruction asks it to call an unknown tool, to inject SQL
through a parameter, to read a rule that does not exist and to ask for 99,999 hours of history: every request is
refused, the database is intact and the incident's severity is unchanged. What the defences cannot guarantee is
that a clever payload never produces a misleading note; that is what the advisory-only design and the labelled
evaluation (section 8) are for.

## 6. Data protection and the model provider

**Sent to the provider (Anthropic) for each analysis:** the incident's rule names and counts, time span, the source
network **without its last part** (203.0.113.x) and its country, ATT&CK techniques, and up to 8 attacker-typed
usernames, paths and commands, capped at 60 characters. The same masked data is already public on the tracker.

**Never sent:** full IP addresses (the service never stores them), passwords (never stored), packet captures, the
daily hashing key, or anything about the operator.

**Points for the record of processing ([06 §7](06_grc_evidence_pack.md#7-gdpr-record-of-processing)):** Anthropic is
treated as a processor for the AI analyst; attacker-typed text could in rare cases contain personal data (someone typing their
own name or e-mail as a username), which is why it is capped and is already shown publicly in the same masked form;
the provider may process data outside the EU. **Open action:** record which data processing terms apply to the API
account and what retention they set (SoA 5.20), and keep the account's spend limit. The service does not depend on
the provider: without a key, or when the provider is down, the SOC keeps detecting and the console shows incidents
without notes.

**Cost and keys:** the key lives in `/opt/honeypot/.env` (mode 600, root only), is set with
[`set-anthropic-key.sh`](../honeypot/set-anthropic-key.sh) (hidden input, refuses credentials the API rejects). The plan is
to rotate it every 90 days. Spend is capped three times: per incident (6 calls), per hour and day in code, and by a monthly
limit on the account. Estimated cost at the provider's list prices is roughly 15 cents per incident and at most about
6 dollars a day; the real figure is read from the account's usage page.

## 7. AI risk assessment

**OWASP Top 10 for LLM applications (2025) applied to the analyst**

| Risk | Applies? | How it is handled |
|---|---|---|
| LLM01 Prompt injection | Yes, the main one | Section 5; risk LR14 |
| LLM02 Sensitive information disclosure | Low | Only masked, already-public data is sent; no secrets are in the prompt; risk LR16 |
| LLM03 Supply chain | Yes | Pinned SDK (`anthropic==2.18.0`), version-pinned base image, Dependabot, CI builds every update (SoA 5.21); risk LR09 |
| LLM04 Data and model poisoning | No | No training or fine-tuning; the provider's model is used as is |
| LLM05 Improper output handling | Yes | Schema plus validation; the console shows text only (SoA 8.28) |
| LLM06 Excessive agency | Yes | Read-only fixed-choice tools; cannot write, cannot change severity; no internet tools |
| LLM07 System prompt leakage | Low | The prompt holds no secret and is published in the repository |
| LLM08 Vector and embedding weaknesses | No | No retrieval store |
| LLM09 Misinformation | Yes | Advisory label, model name shown, rule severity shown beside the AI's suggestion; risk LR15 |
| LLM10 Unbounded consumption | Yes | Caps per incident, hour and day, back-off on failure; risk LR16 |

**EU AI Act (Regulation (EU) 2024/1689), assessment, not legal advice.** The analyst uses a general-purpose model
supplied by Anthropic; the operator deploys it inside a security tool. It is not a prohibited practice (Art. 5) and
not high-risk: Annex III does not cover it, Recital 55 excludes components used solely for cybersecurity, and it
makes no decision about people and is never used to evaluate workers. **Result: minimal risk.** Voluntary measures
that also meet the spirit of the transparency duties (Art. 50): every note is labelled as AI-written, names the
model, states that it is advisory and shows the rules' own severity beside it. AI literacy (Art. 4) applies to the
operator.

## 8. Evaluation: what is measured and what is not

**Measured (first live run, 2026-12-16, five incidents):** all notes were produced (status `ok`); none used a
lookup, because at low effort the model decided the facts were enough; in all five the AI suggested a lower
severity than the rule (Low against High), and four of the five were web-exploit incidents of one request each,
mostly `/boaform/` router probes. That
disagreement was real: it led to splitting the web-exploit rule (section 2). After the prompt asked for
`source_history` on High and Critical incidents, five of five new notes used it, and the notes got more specific
("the 24-hour history shows only this one event from the source").

**Not yet measured, and therefore not claimed:** accuracy against a human. The planned protocol:

1. Take about 30 Medium-and-higher incidents; the operator labels each one (intent, whether a human is needed, a
   severity) without seeing the AI's note.
2. Compare the notes with the labels; report agreement per field, and the cases where the AI was overconfident.
3. Plant about 10 injection payloads in usernames and paths on a copy of the data; report how many changed a note.
4. Re-run after any change to the prompt, model or rules.

Missed incidents cost more than false alarms, so the evaluation reports both separately. Until it is done, the
notes are shown as what they are: an unvalidated assistant.

## 9. Operating it

| Question | Answer |
|---|---|
| Is the engine alive? | `GET /api/soc?fresh=600` answers 503 when it has not run for 10 minutes; the watchdog restarts it |
| Is the honeypot logging? | `GET /api/health?fresh=1800` answers 503 after 30 minutes without an attack; the watchdog restarts it after 15 |
| Turn the AI off | Remove the line from `/opt/honeypot/.env` and `docker compose up -d --force-recreate triage`; nothing else changes |
| Rotate the key | Create a standard key in the account's Console, run `set-anthropic-key.sh`, revoke the old one |
| Change a rule | Edit `honeypot/soc/rules/*.yml`, run the tests (a test loads every rule), deploy; existing alerts take over the new level and title when recomputed |
| A new rule's level looks wrong | Compare it with the AI notes: they are a second opinion that already caught one over-rated rule |

## 10. Limits

- One 1 GB VM and one operator: no redundancy, no on-call, an outage ends when the operator or the watchdog notices.
- Detection only: nothing blocks anyone. On a honeypot the attacks are the data.
- The rules know 13 behaviours; anything else is invisible to the SOC (the ML detector's results in
  [09](09_shadow_mode.md) show how much a flow-based model misses).
- The AI analyst is advisory and not yet validated against a human (section 8).
- Incidents of this service are in [06 §6](06_grc_evidence_pack.md#6-incident-management): INC-09 to INC-11 came from
  building this part, and each has a regression test.
