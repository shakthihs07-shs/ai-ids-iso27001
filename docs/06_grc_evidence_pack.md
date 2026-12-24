# 06 – GRC evidence pack: the live service

The risk assessment in [03](03_iso27001_risk_assessment.md) covers a *hypothetical* company deploying the
detector. This pack covers the system that actually runs: the live honeypot, the attack tracker and the
public demo. Every claim points to a file in this repository or to an evidence snapshot taken from the server,
and a test ([`tests/test_soa.py`](../tests/test_soa.py)) fails if an evidence file named in the Statement of
Applicability is missing.

It is a self-assessment for a one-person service, not a certification and not legal advice.

| Part | Content |
|---|---|
| [1](#1-scope) | Scope |
| [2](#2-security-policy-roles-and-review) | Security policy, roles and review |
| [3](#3-assets-and-classification) | Assets and classification |
| [4](#4-suppliers) | Suppliers |
| [5](#5-statement-of-applicability) | Statement of Applicability: all 93 Annex A controls ([`grc/soa.xlsx`](../grc/soa.xlsx)) |
| [6](#6-incident-management) | Incident playbook and the incident register (11 real incidents) |
| [7](#7-gdpr-record-of-processing) | GDPR: record of processing, legitimate-interest assessment, DPIA screening |
| [8](#8-eu-ai-act-and-nis2) | EU AI Act classification and NIS2 scope |
| [9](#9-model-card-deployed-detector) | Model card of the deployed detector |
| [10](#10-evidence-and-how-to-refresh-it) | Evidence and how to refresh it |
| [11](#11-interested-parties-clause-42) | Interested parties and their requirements (audit finding NC-05) |
| [12](#12-information-security-objectives-clause-62) | Measurable objectives (audit finding NC-03) |
| [13](#13-management-review-clause-93) | Management review: inputs prepared, review not yet held (audit finding NC-04) |
| [07](07_internal_audit_2026-11.md) | **Internal audit, November 2026:** findings and corrective actions for this pack |
| [08](08_live_service_risk_assessment.md) | **Risk assessment of the live service:** 16 risks, each traced to the SoA controls that treat it |
| [09](09_shadow_mode.md) | **Shadow mode:** the detector scores real honeypot traffic; design, privacy, limits and results |
| [doc 10](10_live_soc_and_ai_analyst.md) | **Live SOC and AI analyst:** Sigma rules, incidents, an AI agent that cannot do harm, its data flows and risk assessment |

## 1. Scope

**In scope:** the honeypot VM on Oracle Cloud (Frankfurt) with OpenCanary, the collector and the Caddy web
server; the tracker API; the public pages on GitHub Pages (results dashboard, live IDS console, attack tracker);
the SOC engine and the AI analyst on the same VM ([doc 10](10_live_soc_and_ai_analyst.md)); this repository and its CI;
the operator's laptop as the only admin endpoint.

**Out of scope:** the hypothetical SOC deployment (covered by [03](03_iso27001_risk_assessment.md)) and the
providers' own infrastructure (inherited controls, see section 4).

## 2. Security policy, roles and review

**Policy statement (A.5.1).** The service exists to show real attacks safely. It must never give an attacker
a foothold, never publish data that identifies a person, and stay honest about what it measures. Concretely:

- Administration only by SSH key on a separate port; no passwords anywhere (A.5.15, A.8.5).
- Everything an attacker sends is hostile input: cleaned, capped, escaped, never executed (A.8.26, A.8.28).
- Personal data is minimised before it is stored and deleted on a fixed schedule (A.5.34, A.8.10, A.8.11).
- Every change reaches `main` through a pull request that must pass CI, enforced by a branch ruleset;
  configuration lives in the repository (A.8.9, A.8.32).
- Incidents are recorded with a cause and a lesson, and a regression test where possible (A.5.26, A.5.27).

**Roles (A.5.2).** One person, Shakthi H S, is owner, administrator, incident handler and data controller.
Segregation of duties is therefore not possible (A.5.3 not applicable). The compensating control: a branch
ruleset lets a change reach `main` only through a pull request that passes CI.

**Review (A.5.4, A.5.36).** Quarterly: re-collect the VM evidence (section 10), review the gaps in section 5,
review access, update this pack. After every incident: update section 6.

**Contacts (A.5.5).**

| For | Contact |
|---|---|
| A security incident affecting others (e.g. the VM is abused) | BSI / CERT-Bund, Germany's national CERT |
| A personal-data breach | The Berlin data protection authority (Berliner Beauftragte für Datenschutz und Informationsfreiheit), within 72 hours (GDPR Art. 33) |
| Abuse from or to the VM | Oracle Cloud's abuse reporting |
| Vulnerability reports from the public | GitHub private vulnerability reporting ([SECURITY.md](../SECURITY.md)) |

## 3. Assets and classification

Classes (A.5.12): **Public** (meant to be published), **Internal** (not published, low harm if exposed),
**Confidential** (harm or legal duty if exposed).

| Asset | Where | Class | Owner | Notes |
|---|---|---|---|---|
| Source code, docs, results, risk register | GitHub (public repo), laptop | Public | Operator | MIT licence |
| Demo pages and ONNX models | GitHub Pages | Public | Operator | |
| Tracker statistics and masked events | VM (SQLite), API | Public | Operator | Masked before storage, 30 days |
| Raw honeypot log | VM, root-only volume | Confidential | Operator | Full source addresses and attempted passwords; 7 days |
| Admin SSH key | Operator's laptop | Confidential | Operator | Passphrase-protected, held in the ssh-agent (A.5.17) |
| GitHub and Oracle accounts | Providers | Confidential | Operator | GitHub: 2FA on. Oracle: gap, confirm 2FA (A.8.5) |
| Operator's laptop | Operator | Confidential | Operator | Only admin endpoint; checked with `grc/check_endpoint.ps1`, results kept privately (A.8.1) |
| Honeypot VM | Oracle Cloud, Frankfurt | Internal | Operator | Always Free E2.1.Micro |
| Evidence snapshots | This repository | Public | Operator | No secrets by design |

Acceptable use (A.5.10): honeypot data is used for research and public statistics only. Nobody tries to
re-identify sources, and raw logs are never shared.

## 4. Suppliers

| Supplier | Provides | Risk it brings | Handling |
|---|---|---|---|
| Oracle Cloud | The VM, network, data centre | Idle Always Free VMs can be reclaimed; account in Free Trial | Uptime check alerts; gap: upgrade to Pay As You Go (A.5.23) |
| GitHub | Code hosting, CI, Pages, secret scanning | Account takeover would expose the demo | Two-factor authentication with an authenticator app (A.8.5) |
| Let's Encrypt | TLS certificate | Renewal failure breaks the API | Caddy renews automatically; certificate dates in the evidence snapshot |
| UptimeRobot | External uptime monitoring every 5 minutes (A.8.16) | Sees only public URLs; free plan could change | No credentials or data shared; the GitHub uptime workflow remains as a fallback |
| Anthropic | AI model for the SOC analyst (Claude Opus 5.5) through its API ([doc 10](10_live_soc_and_ai_analyst.md)) | Receives masked incident facts and attacker-typed text; key theft or a run-up of spend; outage; data terms not yet recorded | Only the source network without its last part, the country and capped attacker text are sent, never passwords or full addresses; key in a root-only file; caps per incident, hour and day plus an account spend limit; the SOC works without it; open: record the data processing terms (SoA 5.20) |
| sslip.io | DNS name for the VM | LinkedIn flags the whole domain as possibly malicious (INC-07) | Public links point to GitHub Pages only; a custom domain is planned |
| DB-IP | IP-to-country database (CC BY 4.0) | Download blocked (INC-01) | Fetched at build time with a fallback month; credited on the page |
| PyPI, Docker Hub, GitHub Actions | Dependencies | Vulnerable or compromised packages | Pinned honeypot versions, Dependabot alerts and updates |

Physical controls (A.7.1–7.6, 7.8, 7.11–7.14) are inherited from Oracle and GitHub, both certified to
ISO/IEC 27001.

## 5. Statement of Applicability

Full SoA with justification, evidence and gaps for every control: [`grc/soa.csv`](../grc/soa.csv) and
[`grc/soa.xlsx`](../grc/soa.xlsx). The workbook also shows, for each control, which risks of the live service it
treats ([08](08_live_service_risk_assessment.md)).

| Theme | Implemented | Inherited | Partial | Planned | Not applicable | Total |
|---|---|---|---|---|---|---|
| 5 Organizational | 29 | 0 | 4 | 2 | 2 | 37 |
| 6 People | 3 | 0 | 0 | 0 | 5 | 8 |
| 7 Physical | 1 | 10 | 0 | 1 | 2 | 14 |
| 8 Technological | 24 | 0 | 8 | 0 | 2 | 34 |
| **All** | **57** | **10** | **12** | **3** | **11** | **93** |

The first internal audit ([07](07_internal_audit_2026-11.md)) raised one major and four minor nonconformities;
their corrective actions are tracked there.

**Treatment plan: open gaps**

| Priority | Control | Action | Due |
|---|---|---|---|
| 1 | 8.5 | Confirm two-factor authentication on Oracle | Now |
| 1 | 5.23 | Upgrade Oracle to Pay As You Go (stops idle reclamation); set a 1 EUR budget alert | Now |
| 1 | 8.1 | Bring the laptop to a supported, fully patched operating system (tracked privately) | Now |
| 2 | 7.9 | Enable disk encryption on the laptop, or record a risk acceptance | 1 month |
| 2 | 5.20 | Record which data processing agreement applies to each provider account | 1 month |
| 3 | 5.30 | Rebuild drill: recreate the VM from the repository and time it (target 1 hour) | Yearly |
| 3 | 5.35 | Independent review of this pack by a qualified peer | Yearly |
| 3 | 5.6 | Share honeypot indicators with a community feed such as AbuseIPDB | Optional |

**Closed on 2026-11-21:** admin key passphrase and agent (5.17), GitHub two-factor authentication (8.5,
GitHub part), laptop screen lock (7.7).

**Accepted risks** (documented in the SoA, reviewed quarterly): no labels on individual files (5.13), no
malware scanner while no files are stored (8.7), no leakage monitoring on the VM (8.12), no backup of the
30-day tracker data (8.13), a single honeypot VM (8.14), shared host network so the honeypot sees real source
addresses (8.22), no staging environment (8.31).

## 6. Incident management

### Playbook (A.5.24–5.28)

**Events vs incidents (A.5.25).** Attacks on the fake services are *expected events*: the honeypot exists to
receive them, and they never trigger this process. An *incident* is anything that affects the confidentiality,
integrity or availability of the service itself, or the personal data it holds.

| Severity | Meaning | Examples | Respond within |
|---|---|---|---|
| High | Compromise, or personal data exposed | Attacker reaches a real shell; raw logs or full addresses published | Immediately; GDPR breach check within 72 h |
| Medium | Service down, wrong data published, or a control missing | Tracker offline for hours; duplicated statistics; a privacy gap found | 1 day |
| Low | Degraded, nothing exposed | A build dependency fails; a cosmetic fault | 1 week |

**Steps.**
1. **Detect:** uptime check e-mail, a report through GitHub, or a finding during review.
2. **Assess:** event or incident? Severity? Is personal data involved (then GDPR Art. 33 applies)?
3. **Contain:** for High, stop the containers (`sudo docker compose down` in `/opt/honeypot`) and, if
   needed, stop the VM in the Oracle console. Collect evidence first (section 10) if the VM is still running.
4. **Fix the root cause** in the repository, test it, deploy it.
5. **Verify** with the evidence script and the live pages.
6. **Learn:** record the incident below; add a regression test where the cause can recur.

### Incident register (A.5.26, A.5.27)

All are real. INC-01 to INC-08 happened during deployment and the first day of operation; INC-09 and INC-10 on 2026-12-09, INC-11 from 2026-12-10.

| ID | Date | Severity | What happened | Root cause | Fix | Lesson / prevention |
|---|---|---|---|---|---|---|
| INC-01 | 2026-11-20 | Low | Collector image build failed | DB-IP rejects Python's default User-Agent (HTTP 403) | Send an own User-Agent (`collector/fetch_geo.py`) | Test supplier downloads from the target network before release |
| INC-02 | 2026-11-20 | Medium | Honeypot did not start; fake SSH missing | Hardening too strict: no right to open the log; read-only `/var/tmp` for the SSH host key | `DAC_OVERRIDE` until privileges drop; tmpfs for `/var/tmp` (`docker-compose.yml`) | Verify every hardening flag on the real host; the evidence script now shows them |
| INC-03 | 2026-11-20 | Medium | Probes such as `/.env` and exploit payloads were not recorded | OpenCanary does not log unknown web paths | Log 404 requests (`opencanary/log404.tac`) | Compare raw honeypot output with what reaches the tracker |
| INC-04 | 2026-11-20 | Medium | Statistics doubled after a collector restart | The collector re-read the log from the start | Save the read position with each event in one transaction | Regression test `test_restart_resumes_from_the_saved_position` |
| INC-05 | 2026-11-20 | Low | Live feed stuck on "Connecting…" | gzip compression in Caddy buffered the event stream | Compress static files only (`Caddyfile`) | Test streaming endpoints with compression on, as browsers request it |
| INC-06 | 2026-11-20 | Medium | The operator's own test probes appeared on the public tracker | Testing against production | Deleted the test events | Test with synthetic data locally; delete self-tests immediately |
| INC-07 | 2026-11-20 | Medium | LinkedIn showed visitors "Possible malicious content" for the tracker link | The supplier domain sslip.io is distrusted | Tracker page moved to GitHub Pages; API kept on the VM with CORS for that origin only | Check a link's reputation before publishing it; plan a custom domain |
| INC-08 | 2026-11-21 | Medium | Raw honeypot log kept full addresses and about 15,500 attempted passwords with no time limit | Size-based log rotation only | Daily rotation, 7 days kept (`opencanary/opencanary.conf`) | Review raw data stores, not only what is published; retention now in the evidence snapshot |
| INC-09 | 2026-12-08 | High | From 18:30 UTC the honeypot repeatedly stopped logging: 11 silent gaps, the longest 170 minutes, about 13 hours lost in total until 2026-12-09 09:34. Containers showed "Up" and the 3-hour freshness alert never fired | Bots left fake-SSH sessions hanging (781 open at once); OpenCanary reached its 1,024 open-file limit (`EMFILE`) and accepted no new connections | Restarted OpenCanary; open-file limit 16,384 (`docker-compose.yml`); at most 20 connections per source address (`setup-host.sh limits`); `watchdog.sh` restarts the honeypot after 15 minutes without an attack; freshness alert lowered from 3 hours to 30 minutes | Monitor what the service does (attacks logged), not whether it runs; set alert thresholds from measured traffic (no 15-minute gap in 18 days) instead of a guess |
| INC-10 | 2026-12-09 | High | One request for the tracker's 24-hour statistics froze the whole API for about 30 seconds: the health check timed out and the watchdog restarted the collector, and storing new attacks fell minutes behind | All requests, the live feed and the health check shared one database connection; the statistics ran eight queries over about 500,000 rows on a VM with 1 GB of RAM, and the page asked for them every minute (found by the code audit) | One read-only connection per request; the live feed and health check no longer wait on it; statistics cached for 2 minutes, computed one at a time, refreshed in the background, and 503 when too busy; collector write lock timeout 5 s to 30 s (`collector.py`) | Never share one connection between slow and fast requests; measure public endpoints on the real data size, not on test data |
| INC-11 | 2026-12-10 to 2026-12-16 | Medium | The GitHub uptime workflow failed on every run from 10 December (10 e-mails) with "no attack logged", while the honeypot was healthy | The workflow read the last-attack time from `/api/stats`, which INC-10 made a cache that serves a stale answer while it refreshes; the workflow runs only a few times a day, so it was shown the answer cached at its previous run, up to 18 hours old | The monitor and audit test ask `/api/health?fresh=` (built for this, uncached); the cache serves a stale answer only within twice its lifetime and recomputes beyond that; the default view is refreshed every 9 minutes (`collector.py`, `uptime.yml`) | A fix for one incident can break a monitor of another: after changing what an endpoint returns, check every caller (a test now checks the monitors); read the alert e-mails instead of filtering them |

## 7. GDPR: record of processing

IP addresses are personal data when the holder can be identified with additional information (CJEU,
C-582/14 *Breyer*). Most sources are bots or hijacked machines, but some may belong to individuals, so the
honeypot processes personal data.

**Record of processing activities (Art. 30)**

| Item | Entry |
|---|---|
| Controller | Shakthi H S (private operator of the research honeypot) |
| Purpose | Information security research and public threat statistics |
| Legal basis | Art. 6(1)(f), legitimate interests: network and information security (Recital 49) and research |
| Data subjects | Operators of systems that connect to the honeypot without being invited |
| Data | Source IP address and port, time, target service; usernames, web paths, commands and user agents the source sends; attempted passwords (raw log only); full packets of connections to the fake services (shadow mode, [09](09_shadow_mode.md)), turned into flows and deleted within the hour |
| Recipients | The public sees masked data only. Oracle hosts the VM (processor). GitHub serves static pages and receives no personal data from the service. Anthropic receives masked incident facts for the AI analyst (processor, [doc 10 §6](10_live_soc_and_ai_analyst.md#6-data-protection-and-the-model-provider)) |
| Transfers outside the EU | None by the VM, which is in Frankfurt. The AI analyst sends masked incident facts (source network without its last part, country, capped attacker-typed text) to Anthropic's API, which may process them outside the EU; the legal mechanism is the provider's data processing terms, **to be recorded** (SoA 5.20). Masked data is public by design |
| Retention | Packet captures and flow files: deleted right after hourly scoring, never kept past 2 hours. Raw log: 7 days. Tracker database, shadow results (no addresses), incidents and AI notes: 30 days. The daily hashing key is never stored |
| Security measures | The Statement of Applicability, in particular 5.34, 8.10, 8.11, 8.20, 8.24 |

**Legitimate-interest assessment (three-part test)**
1. **Purpose:** understanding real attack activity is a recognised legitimate interest (Recital 49).
2. **Necessity:** the source address is needed to count sources and to locate their country. Everything else
   is minimised: addresses lose their last part before storage, passwords never reach the tracker, sources
   are counted with a key that changes daily and is never written down.
3. **Balancing:** the data comes from unsolicited connections to a server with no legitimate use, so the
   people behind them cannot reasonably expect privacy for these connections. What is published cannot
   identify anyone, and raw data is deleted after a week. Interests do not override.

**DPIA screening (Art. 35):** no DPIA required. There is no profiling, no decision about individuals, no
special-category data, and the published data cannot identify anyone. The monitoring covers only connections
to the operator's own server, not a publicly accessible area. Revisit if raw data is ever kept longer or
shared.

**Data subject rights (Art. 11):** published records cannot be linked to a person, so the controller cannot
identify data subjects from them. Requests about raw data are answered within the 7-day raw retention.

## 8. EU AI Act and NIS2

**EU AI Act (Regulation (EU) 2024/1689): the detector**

| Question | Answer |
|---|---|
| Is it an AI system (Art. 3(1))? | Yes: a machine-learning model that infers from input how to classify network flows |
| Prohibited practice (Art. 5)? | No |
| High-risk via Annex I (product safety)? | No |
| High-risk via Annex III? | No. Annex III point 2 covers *safety components* of critical digital infrastructure, and Recital 55 states that components used solely for cybersecurity are not safety components. Annex III point 4 (employment) would apply only if the output were used to evaluate workers, which this design excludes |
| Transparency duties (Art. 50)? | No: it does not interact with people or generate content |
| Result | **Minimal risk.** Applies: AI literacy (Art. 4). Voluntary measures in place: model card (section 9), human oversight through the REVIEW band, decision logging, documented limits |

**EU AI Act: the AI analyst.** Assessed in [doc 10 §7](10_live_soc_and_ai_analyst.md#7-ai-risk-assessment): a general-purpose model used
in a security tool, advisory only, no decision about people: **minimal risk**, with every note labelled as AI-written
as a voluntary transparency measure.

**NIS2:** the service is operated by a private individual and is not an essential or important entity, so
NIS2 does not apply. The controls above follow its risk-management measures (Art. 21) anyway: incident
handling, supply-chain security, vulnerability handling, cryptography and access control.

## 9. Model card: deployed detector

| | |
|---|---|
| Model | Gradient Boosting (known attack patterns) plus Isolation Forest trained on benign traffic only (anomalies), with three decision bands |
| Intended use | Prioritising network flows for a SOC analyst: ALERT (score ≥ 0.7), REVIEW (0.2–0.7 or anomalous), ALLOW |
| Not intended for | Blocking traffic automatically; judging individuals; use without an analyst reviewing the REVIEW band |
| Training data | CIC-IDS2017 with corrected labels (KU Leuven DistriNet), 833,240 flows from 70% of Monday–Wednesday, 82 flow features; addresses, ports and times removed |
| Test data | 1,266,736 flows the model never trained on, including 8 attack types absent from training |
| Results | Known attack types: 99.99% detected. Unseen attack types: 70.9% detected, all through the REVIEW band. Benign flows sent to review: 5.1% |
| Known weaknesses | DDoS 1.6%, botnet 6.0%, web brute force 0% and SQL injection 7.7% detected when unseen; password guessing is invisible at flow level; simple traffic padding evades part of the detections (`results/guardrails_evasion.csv`) |
| Oversight | Every REVIEW decision goes to a human; the browser and server versions must agree on all 17,353 replay flows before release |
| Source | [`live/model/card.json`](../live/model/card.json), [`app/train.py`](../app/train.py) |

## 10. Evidence and how to refresh it

| Evidence | What it proves |
|---|---|
| [`grc/evidence/vm-2026-11-21.txt`](../grc/evidence/vm-2026-11-21.txt) | Firewall rules, SSH settings, container hardening, time sync, TLS certificate, log retention, as found on the VM |
| [`grc/soa.csv`](../grc/soa.csv) | Status, justification and evidence for every Annex A control |
| [`tests/test_soa.py`](../tests/test_soa.py) | Every evidence file named in the SoA exists; the summary above matches the SoA |
| [`.github/workflows/uptime.yml`](../.github/workflows/uptime.yml) | Second uptime check (GitHub runs it a few times a day); the primary is an external 5-minute monitor ([evidence](../grc/evidence/uptime-monitors-2026-12-16.txt), earlier configuration: [2026-11-25](../grc/evidence/uptime-monitors-2026-11-25.txt)) |
| [`tests/test_honeypot.py`](../tests/test_honeypot.py) | Privacy, hostile input, retention and firewall rules are tested on every push |
| [`grc/evidence/github-ruleset-protect-main.json`](../grc/evidence/github-ruleset-protect-main.json) | `main` cannot be deleted or force-pushed; changes need a pull request that passes the CI `test` check |
| [`grc/evidence/github-repo-security-2026-11-21.json`](../grc/evidence/github-repo-security-2026-11-21.json) | Secret scanning, push protection, Dependabot alerts and security updates, private vulnerability reporting: all on |
| [`.github/workflows/container.yml`](../.github/workflows/container.yml) | Every update is built and smoke-tested before it merges, the honeypot images included |
| [`tests/test_soc.py`](../tests/test_soc.py), [`tests/test_triage.py`](../tests/test_triage.py) | The rules load and mean what they say; incidents build the same live or caught up; the AI analyst's input is sanitised, its tools are scoped and read-only, and a model that obeys an injected instruction cannot do harm |
| [`grc/audit_tests.sh`](../grc/audit_tests.sh), [`grc/evidence/audit-tests-2026-11-21.txt`](../grc/evidence/audit-tests-2026-11-21.txt) | 25 audit tests re-performing sampled controls from outside the system, and their results |

**Refresh (quarterly and after changes):** copy `grc/collect_evidence.sh` to the VM, run
`sudo bash collect_evidence.sh > vm-$(date -u +%F).txt`, commit the output under `grc/evidence/`, and point
the SoA at the new file.

## 11. Interested parties (clause 4.2)

Corrective action for audit finding **NC-05** ([07](07_internal_audit_2026-11.md)).

| Interested party | What it needs from the service | How the service meets it |
|---|---|---|
| Recruiters and visitors of the public demo | Links that work and are not flagged as unsafe; figures they can verify; honest limits | External monitors and the GitHub check (8.16); public links on GitHub Pages, not sslip.io (INC-07); source code, tests and limits published; AI notes labelled as AI ([doc 10](10_live_soc_and_ai_analyst.md)) |
| People and organisations whose connections are recorded | Minimal data, no profiling, deletion, no way to identify them from what is published | Masking before storage, no passwords stored, daily-keyed hashes, 7-day raw log and 30-day database (section 7); no decisions about individuals |
| Third parties on the internet | That the honeypot cannot be used to attack them | Low-interaction services only, no outbound services, firewall (8.20), shadow tooling without network (09) |
| The operator | A reliable, cheap, low-effort service that is credible evidence of skill | Self-healing, caps on cost, tests, documented limits; objectives in section 12 |
| Oracle Cloud, GitHub, Anthropic, UptimeRobot | Use within their terms; secure handling of accounts and keys | Supplier register (section 4); two-factor authentication; key handling and spend caps (LR16) |
| Dataset and database licensors (CIC-IDS2017, NSL-KDD, DB-IP) | Licence terms and attribution respected | Data not redistributed; attribution on the pages; SoA 5.32 |
| The competent data protection supervisory authority | A lawful, documented processing activity | Record of processing, legitimate-interest assessment, DPIA screening (section 7) |

Reviewed with the risk assessment, and whenever a supplier, a public endpoint or a data flow changes.

## 12. Information security objectives (clause 6.2)

Corrective action for audit finding **NC-03**. Six objectives, each with a way to measure it. First readings were
taken on 2026-12-16 where the data exists; the rest are read at the management review (section 13).

| # | Objective | Target | How it is measured | First reading |
|---|---|---|---|---|
| 1 | Public pages and API stay available | 99% of 5-minute checks up over 30 days | External monitors on the three demo pages and the health endpoint (8.16) | 100% over the last 7 and 30 days, 0 incidents (monitor dashboard, 2026-12-16) |
| 2 | The honeypot never silently stops logging | No gap over 30 minutes; any gap is repaired by the watchdog within 15 minutes | `/api/health?fresh=1800` (monitor and audit test A.8.15); watchdog log | One watchdog action since the INC-09 fix, on 2026-12-09 (INC-10, same day); none since |
| 3 | Attacks become incidents quickly | Average time from first event to alert at most 5 minutes | `detection_delay_seconds` in `/api/soc` | 236 seconds over 7 days (2026-12-16) |
| 4 | Every incident is learned from | Root cause, fix and regression test within 7 days | The incident register (section 6) | INC-09, INC-10, INC-11: 3 of 3; INC-11 took 6 days to notice |
| 5 | No personal data is published or exposed | Audit tests pass in full each quarter; zero full addresses or passwords in any public data or in what is sent to a provider | `grc/audit_tests.sh`; tests in `tests/test_honeypot.py` and `tests/test_triage.py` | 26 of 26 on 2026-11-25; re-run due at the review |
| 6 | The AI analyst is useful and cheap | At least 90% of open Medium-or-higher incidents have a note within 30 minutes; at most 6 USD a day; no note ever changes a severity (by construction) | `analysis` field of `/api/incidents`; the model account's usage page | 26 of 33 (79%) on 2026-12-16, a few hours after the key was set, with the 30 calls an hour cap; spend at the review |

## 13. Management review (clause 9.3)

Corrective action for audit finding **NC-04**. **Status: inputs prepared on 2026-12-16; the review has not been held,
so NC-04 stays open until it is and its minutes are added here.** Due 2026-12-31.

**Inputs (9.3.2)**

| Input | State |
|---|---|
| Status of earlier actions | Audit actions: NC-01 and NC-02 closed; NC-03 and NC-05 documented in sections 11 and 12; NC-04 is this review; OFI-01 (automatic weekly audit run) and OFI-02 (custom domain) open |
| Changes since the audit | Shadow mode (09); the live SOC and AI analyst ([doc 10](10_live_soc_and_ai_analyst.md)); new suppliers Anthropic and UptimeRobot; scikit-learn pin; statistics cache |
| Performance of the ISMS | Objectives (section 12); incidents INC-09 to INC-11 (section 6); audit tests 26 of 26 on 2026-11-25, to be re-run |
| Feedback from interested parties | None recorded; reactions to the public post are not feedback on the ISMS |
| Risk assessment results | 16 risks ([08](08_live_service_risk_assessment.md)); one High residual (LR02, admin laptop); LR14 to LR16 accepted |
| Opportunities for improvement | Custom domain (OFI-02); weekly audit run (OFI-01); validate the AI analyst against labelled incidents (doc 10 §8); the external monitor's alarm is now 30 minutes and `/api/soc` is monitored (done 2026-12-16) |

**Decisions to take at the review (proposals, to be confirmed or changed by the operator):** accept LR02 until the
laptop is updated, due 2026-12-31; fund and run the labelled evaluation of the AI analyst by 2027-01-31; schedule
OFI-01 as a weekly GitHub Action; set the next review for 2027-06.

**Minutes:** *(to be written at the review: date, attendees, decisions, actions, owners, due dates)*
