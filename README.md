# Mini SOC Lab — SSH Brute Force Detection with the Elastic Stack

A small, local SOC lab built to learn SIEM log ingestion, detection-rule
writing, and MITRE ATT&CK mapping. Everything runs on one machine, in Docker,
against a target I own. No attack in here touches anything outside this
`docker compose` project.

## Why I built this

I have hands-on experience operating endpoint tools (Carbon Black EDR) and
reading logs in IBM QRadar and Elastic at a previous role, but no experience
*building* SIEM detections from scratch. Several SOC and security-engineer job
postings in Dublin ask for exactly that: writing detection rules, tuning false
positives, and mapping alerts to MITRE ATT&CK. This lab is me closing that gap
with a concrete, working example instead of a course certificate.

## Architecture

```
┌─────────────┐   SSH login attempts   ┌─────────────┐
│  attacker   │ ─────────────────────► │   target    │
│ (hydra)     │                        │ (sshd +     │
└─────────────┘                        │  rsyslog)   │
                                        └──────┬──────┘
                                               │ auth.log (shared volume)
                                               ▼
                                        ┌─────────────┐
                                        │  filebeat   │  parses the log into
                                        │ (system     │  ECS fields: user.name,
                                        │  module)    │  source.ip, event.outcome
                                        └──────┬──────┘
                                               ▼
                                        ┌─────────────┐
                                        │Elasticsearch│  stores events, runs
                                        │ + detection │  the 3 detection rules
                                        │ rules       │  on a 1-minute schedule
                                        └──────┬──────┘
                                               ▼
                                        ┌─────────────┐
                                        │   Kibana    │  Discover (raw logs),
                                        │             │  Security > Alerts
                                        └─────────────┘
```

All five containers run from one `docker-compose.yml`. The `attacker` service
only starts when explicitly requested (`--profile attack`), so it never runs
by accident.

## Components

| Service | Role |
|---|---|
| `elasticsearch` | Stores events, evaluates detection rules |
| `kibana` | UI: Discover, Security > Alerts, Security > Rules |
| `target` | Ubuntu container running `sshd`; the only thing attacked |
| `filebeat` | Ships `target`'s auth log to Elasticsearch, parsed into ECS fields |
| `attacker` | Runs `hydra` against `target` on demand, for the test scenarios below |

Everything binds to `127.0.0.1` only. Secrets (Elastic/Kibana passwords,
Kibana encryption keys) live in a local `.env` file, generated with
`openssl rand`, and are excluded from version control via `.gitignore`.

## Detection rules

Three rules, written against the ECS fields Filebeat produces
(`event.dataset:"system.auth"`, `event.outcome`, `user.name`, `source.ip`).
JSON definitions are in [`rules/`](rules/).

| Rule | Logic | ATT&CK mapping | Severity |
|---|---|---|---|
| **SSH Brute Force** | ≥5 failed SSH logins from one source IP in the rule window | [T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | Medium |
| **SSH Username Enumeration** | Failed logins using ≥3 distinct usernames from one source IP | [T1087.001 — Local Account (Discovery)](https://attack.mitre.org/techniques/T1087/001/) | Low |
| **Successful Login After Multiple Failures** (EQL sequence) | ≥5 failed logins from a source IP followed by a success, within 5 minutes | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) + [T1078.003 — Valid Accounts (Local)](https://attack.mitre.org/techniques/T1078/003/) | High |

The third rule is the one that actually matters operationally: a brute force
that never succeeds is noise, but a brute force immediately followed by a
successful login means an account was compromised. Chaining the two events
with EQL turns two medium-value signals into one high-confidence alert.

## Test scenarios and results

### 1. Baseline — legitimate user mistyping their password

Simulated 2 wrong passwords followed by the correct one (one connection at a
time, not parallel).

**Result: 0 alerts.** Below the 5-failure threshold on every rule — this is
the behaviour the "false positives" field on the brute-force rule exists to
prevent. A real user who fat-fingers their password twice should never page
anyone.

### 2. Attack — hydra brute force, 4 parallel connections, 11 passwords, one correct

Ran `docker compose --profile attack run attacker`, which tries a small
password list against `labuser` on `target`.

**Result: all three rules fired.**
- SSH Brute Force (medium) — triggered on the failed attempts.
- SSH Username Enumeration (low) — triggered on an earlier run that used
  different usernames (admin, root, oracle, test, deploy) instead of one
  fixed username; confirms the rule works independently of the brute-force
  rule.
- SSH Successful Login After Multiple Failures (high) — triggered, correctly
  flagging that the attack succeeded.

### 3. Tuning attempt — alert suppression on the EQL rule

The high-severity rule fired **7 times** for a single hydra run instead of
once, because hydra opens 4 parallel TCP connections and the EQL sequence
matched once per connection/port combination. I added `alert_suppression`
(group by `source.ip`, 10-minute window) to collapse these into one alert.

**Result: did not fully work.** Re-running the same attack still produced 7
alerts, not 1. My working theory: Kibana's alert suppression consolidates
duplicate alerts *across rule executions*, but these 7 matches were all
produced within the *same* execution (the whole attack finished in under a
minute, inside one 1-minute rule interval), so there was nothing yet to
de-duplicate against.

I'm leaving this unresolved rather than papering over it, because it's a
realistic finding: a detection author has to understand not just *what* a
rule matches, but *how the tool being detected behaves* (hydra's concurrency)
and *how the SIEM's own deduplication is scoped* (across executions, not
within one). A production fix would likely be either lowering
`-t` concurrency expectations out of scope, or aggregating in the rule
query itself (e.g. a `terms` aggregation on `source.ip` with a single
output document) rather than relying on post-hoc suppression.

## What this does and doesn't demonstrate

**Shows:** reading ECS-normalized logs in Elasticsearch/Kibana, writing
threshold and EQL sequence detection rules, mapping them to MITRE ATT&CK,
running a controlled attack against my own infrastructure to validate a rule
fires, and tuning (with an honest note on where tuning didn't fully succeed).

**Does not show:** real SOC experience, a SIEM at production scale, multi-day
log retention/storage tuning, or incident response. This is a single-host lab
built in a few hours over a few days, not a deployed detection program.

## Running it yourself

```bash
cd ~/Desktop/soc-lab
docker compose up -d                        # start the stack + target
# open http://localhost:5601, log in as elastic (password in .env)
docker compose --profile attack run attacker   # run the attack scenario
docker compose stop                         # stop everything
```

## Repo layout

```
docker-compose.yml   # elasticsearch, kibana, target, filebeat, attacker
.env                 # generated secrets (not committed)
filebeat/            # Filebeat config (system/auth module)
target/              # Dockerfile for the SSH target
attacker/            # Dockerfile + password list for the hydra scenario
rules/               # the 3 detection rules, as exported JSON
```
