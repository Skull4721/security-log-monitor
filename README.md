# security-log-monitor

[![CI](https://github.com/Skull4721/security-log-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Skull4721/security-log-monitor/actions/workflows/ci.yml)

A small SIEM-style detection tool. It reads Windows Security events and Linux
`auth.log` files, normalizes them into one event schema, runs YAML detection
rules over them with sliding time windows and per-user baselines, and raises
alerts that are mapped to MITRE ATT&CK, carry their evidence, and say what to
do next. Alerts are de-duplicated, stored in SQLite, and shown in a web
dashboard or on the command line.

![Overview dashboard](docs/overview.png)

## The problem

A small office or clinic usually has no SOC and no SIEM budget, but it still has
an SSH server facing the internet and a Windows file server that someone could
brute force. The logs that would show an attack already exist. Nobody reads
them, because they are mostly noise: internet scanners, people mistyping
passwords, service accounts logging on every few minutes.

This project does the first job of a SOC analyst on those logs: separate the
noise from the few events that matter, explain why each one matters, and give a
concrete next step. It is also a way to practise the skills that come after help
desk: reading raw Windows and Linux security logs, knowing what normal looks
like, and mapping behaviour to ATT&CK.

## Features

- **Two log sources, one schema.** Windows Security events (4624, 4625, 4720,
  4728/4732/4756, 1102) exported by a PowerShell script, and Linux
  `auth.log`/`secure` (sshd, sudo, useradd, usermod, gpasswd) in both the classic
  `Dec  5 10:15:32` format and rsyslog's ISO 8601 format. Everything becomes
  `timestamp (UTC), host, user, source_ip, event_type, outcome, raw` plus a few
  extra attributes.
- **Malformed input is counted, never fatal.** Truncated lines, NUL padding,
  broken JSON and impossible dates are skipped and reported per file with the
  first bad line numbers. `--fail-on-malformed` turns them into an error for CI.
- **Ten bundled rules** in YAML, covering brute force, password spraying,
  logon after failures, account creation, privileged group changes, log
  clearing, unusual logon hours, new countries and first-time sudo. Unknown keys
  and bad field names are schema errors, so a typo cannot silently disable a rule.
- **Five detection types**: `match`, `threshold` (count or distinct count in a
  sliding window), `sequence` (N failures then a success), `rare_hour`
  (per-user hour-of-day baseline) and `new_value` (first time a user is seen
  with a value, such as a country).
- **Suppression and de-duplication.** A 45-guess brute force is one alert with 45
  evidence events, not 36 alerts. Rescanning the same logs adds nothing.
- **Learned baselines persist** in SQLite between scans, so daily scans of new
  logs keep their history.
- **Alerts carry** severity, ATT&CK technique IDs with names and links,
  the evidence events (parsed fields and the raw line), why the rule fired,
  related alerts, known false positives and a recommended response.
- **Interfaces:** `slm scan`, `slm rules list|validate`, a FastAPI + Jinja
  dashboard (alert list with filters, alert detail with evidence timeline,
  alerts by technique, top source IPs, open/acknowledged/closed status) and a
  small JSON API.
- **Log generator and evaluation.** A realistic benign week with injected
  attacks, and `slm evaluate` to measure detection and false positives.

| Alert detail with evidence timeline | Alerts by ATT&CK technique |
|---|---|
| ![Alert detail](docs/alert-detail.png) | ![Techniques](docs/techniques.png) |

![Alert list with filters](docs/alerts.png)

## Rules

| Rule | ATT&CK | Why it matters | Response |
|---|---|---|---|
| SLM-001 SSH brute force against one account (10 failures, same IP/user/host, 5 min) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | Automated guessing against an internet-facing SSH server. One weak password is enough. | Block the IP (or fail2ban), check no logon from it succeeded, disable SSH password auth. |
| SLM-002 Windows brute force against one account (10 x 4625, same user/host, 5 min) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | Guessing against RDP/SMB, often from an already infected internal machine. | Find and isolate the source, check for lockout, reset the password if any logon succeeded. |
| SLM-003 Password spraying from one source (10 distinct users, 15 min) | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | One common password tried across many accounts stays under per-account lockout. | Block the source, review every targeted account for a successful logon, enforce MFA. |
| SLM-004 Successful logon right after many failures (5+ failures then success, 15 min) | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force + [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | The guessing may have worked. This is the alert to act on first. | Confirm with the owner; if unconfirmed, disable, end sessions, reset, review the session. |
| SLM-005 New local account created (4720, useradd) | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account | Attackers add accounts to keep access after the first foothold is cleaned up. | Match it to a ticket; otherwise disable it and investigate the creator's session. |
| SLM-006 Account added to a privileged group (4728/4732/4756, usermod/gpasswd) | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | Admins, Domain Admins, sudo, wheel or docker membership means full control. | Confirm approval; otherwise remove the member and disable the account that made the change. |
| SLM-007 Security event log cleared (1102) | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) Clear Windows Event Logs | Almost never routine; usually an attempt to remove evidence. | Treat the host as compromised, recover forwarded logs, review the clearing account. |
| SLM-008 Logon at an unusual hour for this user | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | Stolen credentials are often used when the real user is asleep. | Check with the user, review source IP and session activity, escalate if other alerts match. |
| SLM-009 Logon from a country new for this user | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts + [T1133](https://attack.mitre.org/techniques/T1133/) External Remote Services | Credentials used from attacker infrastructure abroad. | Confirm travel/VPN; otherwise end sessions and reset the password. |
| SLM-010 First sudo to root by this user | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Sudo and Sudo Caching | Either a role change or someone escalating with the user's account. | Confirm the need, review the command, remove unneeded sudo rights. |

Each rule file in [`src/slm/rules/`](src/slm/rules/) also lists known false
positives, which the dashboard shows next to the response.

## Architecture

```mermaid
flowchart LR
    subgraph Inputs
      PS["Export-SecurityEvents.ps1<br/>(Get-WinEvent → JSON Lines)"]
      AUTH["/var/log/auth.log<br/>classic + ISO timestamps"]
      GEN["slm generate<br/>benign week + attacks"]
    end
    subgraph Ingest["parsers/"]
      DET["format detection<br/>(.gz supported)"]
      WIN["windows.py"]
      LIN["linux.py"]
    end
    PS --> DET
    AUTH --> DET
    GEN --> DET
    DET --> WIN & LIN
    WIN & LIN -->|"Event (UTC, host, user,<br/>source_ip, type, outcome, raw)"| ENG
    subgraph ENG["engine/"]
      GEO["GeoIP enrich"] --> RUN["detectors:<br/>match · threshold · sequence<br/>rare_hour · new_value"]
      RUN -->|findings| AGG["suppression +<br/>dedup → Alert"]
    end
    RULES["rules/*.yaml<br/>(pydantic schema)"] --> RUN
    AGG --> DB[("SQLite<br/>alerts · evidence ·<br/>baselines · scans")]
    DB -->|baseline state| RUN
    DB --> CLI["slm scan / CLI output"]
    DB --> WEB["FastAPI + Jinja dashboard<br/>+ JSON API"]
```

The parsers, detectors and alert aggregation are pure Python with no I/O and
no clock, which is why they are easy to test. `store.py`, `cli.py` and `web/`
are the only modules that touch disk or the network.

## Run it locally

Python 3.11 or newer.

**Windows (PowerShell)**

```powershell
git clone https://github.com/Skull4721/security-log-monitor.git
cd security-log-monitor
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
slm demo                      # generates demo_logs\ and demo.db
slm serve --db demo.db        # http://127.0.0.1:8105
```

**macOS / Linux**

```bash
git clone https://github.com/Skull4721/security-log-monitor.git
cd security-log-monitor
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
slm demo
slm serve --db demo.db        # http://127.0.0.1:8105
```

`slm demo` writes a synthetic week of logs for a small clinic network (a Linux
bastion, web and database server, a Windows file server and two workstations)
with all eleven attack scenarios, scans it and prints the alerts. The
dashboard has no login and binds to 127.0.0.1; it is meant for local use only.

Other commands:

```bash
slm scan path/to/logs --since 24h          # files or folders, searched recursively
slm scan logs/ --json --no-store           # print alerts as JSON, save nothing
slm scan logs/ --fail-on high              # exit code 2 if any high/critical alert
slm scan logs/ --tz America/Denver         # time zone of classic syslog timestamps
slm rules list
slm rules validate ./my-rules
slm generate --out logs --seed 3 --scenarios password_spray,log_cleared
slm evaluate --seeds 30
```

Settings: `--db` or `SLM_DB` (default `slm.db`), `--rules` or `SLM_RULES_DIR`,
`--geoip` for a CSV of `cidr,country_code,country_name`. See `.env.example`.

## Point it at your own Windows PC

1. Open PowerShell **as administrator** (the Security log is admin-only) in the
   repository folder.
2. Export the last 7 days. `-ExecutionPolicy Bypass` applies to this one process
   only and changes no system setting:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\Export-SecurityEvents.ps1 -Hours 168 -OutFile .\logs\windows-security.jsonl
   ```

   The script only reads events. It writes UTF-8 JSON Lines with UTC
   timestamps, works in Windows PowerShell 5.1 and PowerShell 7, and can also
   convert a saved log: `-EvtxPath .\Security.evtx`. Run
   `Get-Help .\scripts\Export-SecurityEvents.ps1 -Full` for all options.
3. Scan it (no admin needed):

   ```powershell
   slm scan .\logs --db my.db
   slm serve --db my.db
   ```

If you see few or no 4624/4625 events, logon auditing is off. Turn it on with
`auditpol /set /subcategory:"Logon" /success:enable /failure:enable` (and the
same for "User Account Management" and "Security Group Management").

The baseline rules (SLM-008/009/010) learn for 3 days before they alert, so
scan a week of history first, then scan new exports daily against the same
database.

**Linux:** copy `/var/log/auth.log*` (Debian/Ubuntu) or `/var/log/secure*`
(RHEL/Fedora); rotated `.gz` files are read directly. Reading them usually needs
`sudo` or membership in the `adm` group. On journald-only systems, export with
`journalctl -o short-iso --since "7 days ago" > auth.log`; unrelated lines are
ignored.

## Measured detection results

Measured with `slm evaluate --seeds 30`: for each of 30 random seeds, a benign
week (about 1,300 security events after parsing, plus noise lines) is scanned
on its own, then once per attack scenario with that one attack injected on the
last two days. A scenario counts as detected when every expected rule raises
an alert whose evidence contains an injected line. Any alert without injected
evidence counts as a false positive.

| Scenario | Expected rule(s) | Detected | Other rules that also fired |
|---|---|---|---|
| ssh_bruteforce | SLM-001 | 30/30 | - |
| windows_bruteforce | SLM-002 | 30/30 | - |
| password_spray | SLM-003 | 30/30 | - |
| brute_then_success | SLM-004 | 30/30 | SLM-009 (30) |
| new_local_account | SLM-005 | 30/30 | - |
| admin_group_add | SLM-006 | 30/30 | - |
| log_cleared | SLM-007 | 30/30 | - |
| unusual_hour | SLM-008 | 30/30 | - |
| new_country | SLM-009 | 30/30 | - |
| first_sudo_root | SLM-010 | 30/30 | - |
| linux_persistence | SLM-005, SLM-006 | 30/30 | - |

- False positives on benign-only weeks: **0 alerts across 30 weeks**.
- False positives in the 330 attack runs: **0**.
- Malformed lines in each generated week: 3, all counted and skipped.
- The extra SLM-009 in `brute_then_success` is correct: the attacker's
  successful logon also came from a country new for that user.

Read these numbers for what they are. The benign data is synthetic and I wrote
both the generator and the rules, so this shows the rules ignore the noise
patterns the generator models (scanner bursts of 1-4 guesses, 1-2 password
typos, 24/7 service accounts, machine-account and service logons, rsyslog
"message repeated" lines). It is not a false-positive rate for a real network.
The test suite runs the same checks on 5 seeds for the benign week and every
scenario on every commit.

## Writing a rule

```yaml
id: SLM-003
title: Password spraying from one source
description: One source IP failing to log on as many different accounts.
severity: high                      # low | medium | high | critical
attack:
  - id: T1110.003
    name: "Brute Force: Password Spraying"
    tactic: Credential Access
detection:
  type: threshold                   # match | threshold | sequence | rare_hour | new_value
  filter:                           # all must match; a list means "any of"; case-insensitive
    event_type: logon
    outcome: failure
  group_by: [source_ip]
  distinct: user                    # count distinct users instead of events
  window: 15m
  threshold: 10
suppression:
  window: 2h                        # merge repeat hits for the same key into one alert
response: Block or isolate the source, then review every targeted account...
false_positives:
  - A shared jump host or NAT gateway where many users mistype passwords.
```

Fields are `timestamp, host, user, source_ip, event_type, outcome, source` or
`attrs.<name>` (for example `attrs.group`, `attrs.logon_type`,
`attrs.country`). `slm rules validate DIR` checks a folder and reports every
problem with its file and location.

## How the detection works

- **Sliding windows.** `threshold` keeps a per-group queue of matching events
  and drops anything older than the window on each new event, so the count is
  always for the last N minutes, not fixed buckets. Idle groups are swept so
  memory stays bounded on long inputs.
- **Sequences.** `sequence` tracks recent failures per group; a success with at
  least `threshold` failures in the window fires, then the group resets.
- **Baselines.** `rare_hour` keeps a 24-bucket histogram of logon hours per
  user and alerts when there is no history within `tolerance_hours` of the new
  logon. `new_value` keeps the set of values (countries, sudo targets) per user.
  Both stay silent for a `learning_period` (3 days) and until the user has
  `min_events` of history. Their state is saved to SQLite after each scan, with
  the last processed timestamp so a rescan of the same file does not count
  events twice.
- **Suppression.** Hits with the same rule and group key within the
  suppression window (measured from the alert's first event) merge into one
  alert: evidence is de-duplicated and capped at `max_evidence` (100), while
  `event_count` and `hit_count` keep the full totals. A stable fingerprint
  (rule, key, first event time) makes saving idempotent.

## Testing

```bash
pip install -r requirements-dev.txt && pip install -e .
ruff check . && ruff format --check .
pytest --cov=slm
```

154 tests, 98% line coverage (measured locally). They cover:

- parsers: both syslog timestamp styles, year rollover, local time zones,
  "message repeated" expansion, sudo/useradd/usermod/gpasswd, noise filtering,
  a fixture that mimics the PowerShell export (BOM, CRLF, 7-digit fractions,
  newest first), and malformed lines being counted and skipped;
- window logic: exact thresholds, window boundaries, eviction, distinct counts,
  per-group isolation, case-insensitive grouping, sweeping idle groups;
- baselines: learning period, minimum history, tolerance, wrap-around at
  midnight, anomalies not training the baseline, state save/restore and resume;
- suppression: merging, new alerts after the window, evidence de-duplication
  and caps, and 500 brute-force events producing one alert;
- the rule schema: every rejection path, duplicate IDs, disabled rules;
- end to end: every attack scenario detected with zero false positives, the
  benign week on 5 seeds producing zero alerts, the CLI, the store and the
  dashboard (including HTML escaping of hostile log content).

CI (GitHub Actions) runs ruff, the tests with an 85% coverage floor, rule
validation and a 5-seed evaluation on Ubuntu. A second job on `windows-latest`
lints the PowerShell script with PSScriptAnalyzer, runs it for real against the
runner's Security log in both Windows PowerShell 5.1 and PowerShell 7, and
parses the output with `slm scan --fail-on-malformed`.

## Tech stack

| Area | Tools |
|---|---|
| Language | Python 3.11+, PowerShell |
| Web | FastAPI, Uvicorn, Jinja2 |
| Rules | YAML detection rules validated with Pydantic |
| Log sources | Windows Security events and Linux auth logs |
| Mapping | MITRE ATT&CK techniques |
| Quality | pytest, Ruff, PSScriptAnalyzer |
| CI | GitHub Actions on Linux and Windows |

## What CI checks

Every push and pull request runs [GitHub Actions](.github/workflows/ci.yml):

- **Lint and test (Python)**: Ruff; Validate bundled rules; Tests with coverage; Detection evaluation (5 seeds)
- **PowerShell export script (Windows)**: PSScriptAnalyzer; Export Security events with Windows PowerShell 5.1; Export Security events with PowerShell 7; Parse the real exports

## Design decisions and trade-offs

- **Pure Python detectors instead of SQL queries.** Streaming events through
  small state machines makes sliding windows and baselines easy to reason about
  and test. The cost is that everything for one scan is in memory; that is fine
  for a single host or a small office (a week is a few thousand events), not
  for millions of events a day.
- **YAML rules, Sigma-inspired but simpler.** Real Sigma needs a backend per
  query language. Here the schema is small and strict (pydantic with
  `extra="forbid"`), which trades expressiveness (no regex, no OR across fields)
  for rules a beginner can read and that fail loudly when wrong.
- **Usernames without domains.** `CLINIC\jsmith` and `jsmith` on Linux are
  the same entity in rules. Simple and usually right in small environments;
  wrong where different domains reuse names.
- **Noise filtered in the parser.** Machine accounts (`PC$`), SYSTEM/LOCAL
  SERVICE, and service/batch logon types are dropped as "ignored". This removes
  most Windows volume but means a rule cannot see them.
- **Brute force grouped per account, spraying per source.** This keeps the two
  techniques apart. A tool cycling a few users with many passwords will raise
  one SLM-001 alert per user.
- **Anomalies do not train `rare_hour`.** An attacker cannot teach the baseline
  by repeating the behaviour, but a user who really changes shift keeps getting
  a daily low-severity alert until the baseline is reset.
- **Suppression window counted from the first event.** A long campaign shows as
  one alert per window instead of one alert that never closes.
- **SQLite and server-rendered HTML.** No services to run, no JS build, works
  the same on Windows and Linux.

## Limitations

- The GeoIP data is a fake fixture built from documentation-only IP ranges. For
  real use, convert a GeoLite2/IP2Location country CSV to
  `cidr,country_code,country_name` and pass `--geoip`.
- Hours in `rare_hour` are UTC. The 2-hour tolerance absorbs daylight saving
  shifts, but users who work across midnight UTC need a wider tolerance.
- Windows and threshold state are not carried between scans, so an attack that
  straddles two scan runs can be under-counted. Overlap the `--since` windows.
- Classic syslog lines have no year or time zone; the year is inferred from the
  scan time and the zone comes from `--tz`.
- Only the event IDs and messages listed above are parsed. Kerberos (4768/4771),
  NTLM (4776), PowerShell and Sysmon events are not.
- The dashboard has no authentication or CSRF protection. Keep it on localhost.
- The detection numbers come from synthetic data (see above).
- The PowerShell export script has not been run on a production domain controller. CI runs it on a
  hosted Windows runner with Windows PowerShell 5.1 and PowerShell 7, exports real Security events,
  and checks that the parser reads them (passing).

## Ideas for later

- More Windows sources: Kerberos/NTLM failures for domain controllers, 4740
  lockouts, 4698 scheduled tasks, Sysmon process events.
- Correlation rules across alerts (for example SLM-004 followed by SLM-005 on
  the same host within an hour raises a critical "intrusion chain" alert).
- Real-time mode tailing `auth.log` and the Windows event log.
- Export alerts as Sigma rules and to a ticketing system or a webhook.
- Per-user working-hour time zones for `rare_hour`.

## Project layout

```
src/slm/
  parsers/        linux.py, windows.py, format detection and ingest
  engine/         filters, detectors (windows, sequences, baselines), suppression
  rules/          bundled detection rules (YAML)
  data/           fake GeoIP fixture
  ruleset.py      rule schema and loader
  generator.py    synthetic benign week + attack scenarios
  evaluate.py     detection / false-positive measurement
  store.py        SQLite storage
  cli.py          slm command
  web/            FastAPI app, Jinja templates, CSS
scripts/Export-SecurityEvents.ps1
tests/
```

## License

MIT
