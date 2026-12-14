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

### 3. Tuning — diagnosing duplicate alerts on the EQL rule

The high-severity rule fired **7 times** for a single hydra run instead of
once. I worked through this as a real tuning problem rather than guessing at
a fix:

**Hypothesis 1 — hydra's 4 parallel connections cause duplicate matches.**
Tested by re-running the attack with `-t 1` (fully serial, one connection at
a time). **Result: still 7 alerts.** Hypothesis rejected — concurrency in
the attack tool was not the cause.

**Hypothesis 2 — Kibana's alert suppression isn't applying.** I had added
`alert_suppression` (group by `source.ip`, 10-minute window) to the rule via
the API; the rule definition confirmed it saved. I then queried the raw
alert documents directly in Elasticsearch and checked for a
`kibana.alert.suppression` field, which Kibana attaches to a suppressed
alert. **Result: none of the 7 alerts carried it** — suppression never
applied to this rule, even though the API accepted and stored the setting.

**Root cause, confirmed:** the password list sends 11 attempts and only the
last succeeds, so the target log has **10 consecutive failures**, not 5. My
rule's EQL query reads `[failure] with runs=5` then `[success]`. Elastic's
EQL engine treats "a run of at least 5" as satisfied by *any* 5-or-more-long
window inside that run of 10, and reports each qualifying window as a
separate sequence match. Ten consecutive failures produce several valid
5-or-longer windows ending right before the success event, so the engine
correctly reports several real sequence matches — Kibana just doesn't fold
them into one alert here, and `alert_suppression` does not currently do that
folding for EQL sequence rules.

**Why I didn't "fix" this with a quick patch:** the tempting shortcut —
dropping `with runs=5` to a plain 2-step sequence (`failure` → `success`,
no run count) — breaks the behaviour verified in baseline scenario 1: a
user who mistypes their password once or twice before logging in correctly
would then trigger a "high severity, likely compromised account" alert,
which is exactly the false positive the original threshold was designed to
prevent. A real fix belongs upstream of the rule, not in the rule's
matching logic: pre-aggregate failures per `source.ip` into a single rolled-up
event (e.g. with an Elasticsearch transform) before the sequence rule ever
sees them, so there's one failure-count document to chain against the
success, not ten raw events the EQL engine can re-slice. That's a
production-grade fix I'm noting here rather than building, since it needs
infrastructure (a transform job) beyond this lab's scope.

**Takeaway:** the SOC-relevant skill here isn't "write a rule that never
duplicates" — it's being able to look at alert volume, form a falsifiable
hypothesis, test it, reject it when the evidence says so, and correctly
scope what a real fix would need versus what a quick patch would quietly
break.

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
