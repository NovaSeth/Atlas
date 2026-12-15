# Architecture

Atlas watches one server in three layers. The layers talk through **files and exit codes**, never through calls:
a file survives a process restart, a network outage and the death of an AI session; a call does not.

```mermaid
flowchart LR
    SENS["Sensors<br/>measure, print, exit 0/1/2"] --> SENT["Sentinel<br/>bus, dedup, severity,<br/>escalation"]
    SENT --> RES["Resident (optional AI)<br/>investigate, fix, report"]
    SENT -->|"own path, no LLM"| HUMAN["Human"]
    RES --> HUMAN
```

### System context and trust boundaries

Who talks to whom, and where the trust changes. Everything from the internet and from local users is untrusted
text; the model provider sits outside the host and sees what the agent reads (see
[security.md](security.md#threat-model)).

```mermaid
C4Context
    title Atlas - system context and trust boundaries
    Person(human, "Operator", "Receives mail or a notice; acknowledges alerts")
    Boundary(outside, "Outside the host (untrusted or external)") {
        System_Ext(internet, "Internet clients", "Requests, SSH attempts: attacker-controlled text")
        System_Ext(mta, "Mail and notification channel", "MTA, SENTINEL_NOTIFY_CMD target")
        System_Ext(provider, "Model provider", "Receives what the agent reads")
        System_Ext(hb, "Heartbeat URL (opt-in)", "SENTINEL_HEARTBEAT_URL, empty by default")
    }
    Boundary(host, "The monitored host") {
        Boundary(unpriv, "Unprivileged zone") {
            System(atlas, "Atlas", "Sensors, patrol, stream, bus, escalation; account atlas")
            System_Ext(locals, "Local users", "Can write the journal and run sudo")
            System(agent, "AI agent (optional)", "Reads alerts, may act with sudo after a human message")
        }
        Boundary(priv, "Privileged zone") {
            System_Ext(root, "sudo and root", "Fixed read-only command lines for atlas; agent policy is opt-in")
        }
    }
    Rel(internet, atlas, "Apache log lines, sshd journal")
    Rel(locals, atlas, "journal entries, sudo command lines")
    Rel(atlas, root, "reads through sudoers rules")
    Rel(atlas, agent, "wakes via session sensor (capped)")
    Rel(agent, root, "sudo, after a human message when tainted")
    Rel(agent, provider, "context: IPs, user names, config")
    Rel(atlas, mta, "escalation, outbox")
    Rel(mta, human, "mail")
    Rel(atlas, hb, "one GET per clean run")
```

### Containers and flows

```mermaid
C4Container
    title Atlas - containers and the main flows
    Person(human, "Operator", "Mail or notify command")
    Boundary(outside, "Outside the host") {
        System_Ext(internet, "Internet clients", "Untrusted request paths and user names")
        System_Ext(mta, "MTA / notify channel", "Delivers to the operator")
        System_Ext(hb, "Heartbeat URL", "Opt-in GET")
    }
    Boundary(host, "Host: Atlas account (unprivileged)") {
        Container(apache, "Apache log", "file", "Sensitive-path log")
        Container(stream, "stream.py", "systemd daemon", "Follows journal and Apache log; sanitizes; checks sudo sender")
        Container(bus, "events.jsonl", "bus, flock", "One JSON event per line")
        Container(router, "router", "in the daemon", "Critical events when the agent is absent; wake budget")
        Container(outbox, "runtime/outbox", "files", "Notices waiting for delivery")
        Container(patrol, "patrol.sh", "cron, 30 min", "Sensors and ALERT")
        Container(alert, "ALERT", "file", "Current findings, ack, episode")
        Container(esc, "escalation.sh", "systemd timer, 10 min", "Heartbeat checks, mail, unhandled alert events, drain outbox, digest")
        Container(sensor, "session-sensor.sh", "background command of the agent", "One redacted line per change")
    }
    Boundary(agentz, "AI agent session (optional)") {
        Container(agent, "Agent", "LLM session", "Investigates, reports; taint gate guards it")
    }
    Boundary(privz, "Privileged") {
        Container(sudo, "sudo / root", "sudoers rules", "Read-only commands; agent policy opt-in")
    }
    Rel(internet, apache, "requests")
    Rel(apache, stream, "tail")
    Rel(stream, bus, "emit")
    Rel(bus, sensor, "follow, redacted, capped")
    Rel(sensor, agent, "wakes")
    Rel(agent, sudo, "privileged actions")
    Rel(patrol, alert, "writes")
    Rel(patrol, sudo, "measurements")
    Rel(alert, esc, "age, ack")
    Rel(bus, router, "critical events")
    Rel(bus, esc, "alert events nobody handled")
    Rel(router, outbox, "when no channel accepts")
    Rel(outbox, esc, "drain")
    Rel(esc, mta, "mail")
    Rel(mta, human, "notice")
    Rel(esc, hb, "GET, if configured")
```

The flows to read: internet -> Apache log -> stream -> bus -> session sensor -> agent -> sudo/root; patrol -> ALERT;
escalation -> human; router -> outbox -> escalation.

| Layer | Form | May | May not |
|---|---|---|---|
| **sensor** | one bash/Python file, stdlib only | measure, print findings, write its own heartbeat | interpret, alarm, repair, call an LLM |
| **sentinel** | cron + a systemd daemon + a systemd timer, plain code, state on disk | collect, deduplicate, classify severity, rate-limit, escalate | guess causes, run repairs, depend on an LLM |
| **resident** | an AI agent session (optional) | investigate, conclude, repair, report to the human | be a precondition for the two layers above |

The guarantee is in the code, not in a promise: no sensor or sentinel process imports an LLM client, reads its
configuration or checks whether a session is alive in order to work. Acceptance test of the whole design: kill the
AI session, cause a critical event, and the human must still be notified.

## The periodic layer (`atlas/`)

`patrol.sh` runs from cron every 30 minutes, under `nice`, and calls each sensor under its own time limit:

| Section header | Sensor | Exit 1 means |
|---|---|---|
| `ATLAS DRIFT` | `atlas.py check` | the machine's identity differs from `baseline.json` |
| `CRON JOBS` | `jobs.sh` (your `jobs.d/` contracts) | a scheduled job did not run or did not succeed |
| `SSH: LOGINS FROM UNKNOWN IP` | `sensors/ssh_logins.py --text` | a successful login from outside `known-ips.txt` in 24 h |
| `RESOURCE AND CERTIFICATE THRESHOLDS` | `atlas.py thresholds` | disk, RAM or a certificate crossed its threshold |
| `HTTP PROBES` | `sensors/http_probes.py` | a vhost answered an unexpected first status code |
| `SILENT FAILURES (...)` | `atlas.py silent` | a timer-started service ended its last run in error |

Section headers are fixed English identifiers: they are part of the bus fingerprint, so they never depend on the
language setting. Everything inside a section comes from the message catalog (`i18n/<lang>.json`).

`atlas.py check` with a collector that failed prints the UNKNOWN block **and** the diff of the sections that did measure (exit 2; `bless` stays refused). A timer-started service counts as failed silently when the last line of its journal says `Failed with result`, and as healthy for `Succeeded`, `Finished` or `Deactivated successfully`. A job contract's last line is cleaned (printable characters, 120 at most) and a placeholder inside a value is never expanded (one-pass substitution).

The patrol also runs every executable `bridges.d/*` (report bridges, see configuration). It never changes the
baseline: only `atlas.py bless` does, run deliberately by a human or the resident after a change is understood.

### The snapshot sections

`atlas.py snap` measures the machine's identity in sections; `check` diffs each against `baseline.json`. Two sections were added in 0.5.0:

- `groups`: every group that has a member (the member list of `/etc/group` plus every user whose primary gid is the group's, whether or not the user name equals the group name) and every group with gid 0. An unreadable `/etc/group` or `/etc/passwd`, or a malformed line, is a section error.
- `persist_files`: for the files in `sshd_config.d`, `profile.d`, `cron.hourly`, `cron.daily`, `cron.weekly`, `cron.monthly` (dotfiles included, not recursive) and for `/etc/crontab`: mode, owner and a hash, never a size or a time (`vitals` is the only section with volatile numbers). More than 500 entries in one directory gives the fixed text `more than 500 entries, not hashed` (equal on every run); a file over 64 MiB is UNKNOWN for that path. Unit drop-ins (`<unit>.d/*.conf`) are hashed with the units; a symlinked `.d` directory or unit is recorded as a link with its owner.

Files are read without `sudo` when the Atlas account may read them (`lstat`, then an `O_NOFOLLOW` open and a check that the opened file is the one `lstat` saw). Only on a permission error, and only when the path matches the sudoers pattern, `sudo sha256sum <path>` is used. An error is kept per path: the error key is `section:path` (for example `persist_files:/etc/cron.d/x`), so one unreadable file makes that path UNKNOWN, not the whole section; the rest of the diff is still printed, exit 2, and `bless` stays refused.
The first `check` after an upgrade shows `+ ADDED groups` and `+ ADDED persist_files` (and `[authorized_keys2]` fingerprints on hosts that have that file); review and `bless` once. A symlink swapped in between the `lstat` and the `sudo sha256sum` is a known time-of-check gap: only 16 hex characters of the hash are kept. Not covered: per-connection `sshd@<n>.service` units, a custom `AuthorizedKeysFile`, groups from NSS.

The `silent` verdict (a timer-started service that ended in error) reads only journal lines whose source is `systemd[1]:`: a line the service itself printed (stdout) can never make a verdict. `ssh_logins` reads the journal units `ssh` and `sshd`.

HTTP probes alarm on the first failed patrol, by design (D-AM-21): there is no hysteresis. The owner prefers an outage reported at once to fewer wakes; the cost is one wake per transient probe failure.

The `services.running` list leaves out `user@<uid>.service` (uid 0 to 4294967294), the per-login systemd user manager that
starts at a user's first login and stops at the last logout; otherwise every SSH session would show as drift. A
baseline recorded before this rule that still lists the unit does not drift: `check` ignores it on both sides.

### The sensor contract

Every sensor obeys all of this; code that does not is a script that sometimes says something, not a sensor.

1. **Three exit codes, not two.** `0` measured and clean, `1` measured and bad (findings on stdout), `2` could not
   measure (reason on stderr; findings that were measured may still be on stdout, and the patrol keeps them next to the reasons). Exit 1 with an empty stdout is UNKNOWN (a finding without text cannot be judged). Any other code, an uncaught exception, or the time limit, is also UNKNOWN, never clean. The bus event of an UNKNOWN section carries `reasons` and `findings` (bounded lists) and `findings_more` (how many were left out).
2. **A heartbeat independent of the result.** `heartbeat.log` gets a line on every patrol run whatever the
   outcome (`ok`, `alarm (...)`, `unknown (...)`), so a dead patrol never looks like a live one with an alarm.
3. **Measure at the source.** Read the log file, the unit's journal, the actual binary - not a summary of them.
4. **Bounded time and resources.** Each sensor has a time limit; the daemon has `MemoryMax`, `CPUQuota` and a
   watchdog. Sized for a single vCPU.
5. **No side effects.** Sensors read; only the patrol writes, and only into the state directory.

### `ALERT`, acknowledgement and the episode

- An ALERT body states **stable facts** (a condition and its threshold, "disk /: at least 90% used"), never a live value or a timestamp: such text would change every run and defeat the acknowledgement (no live counters in text that is compared for change). Live values are in `atlas.py show`. The wording of some bodies changed in 0.4.0, which causes one re-alert per standing alarm after the upgrade.
- `ALERT` is rewritten only when its **content** changes (everything but the first line, which is the time the
  content first appeared). Writes are atomic (temp file + rename), so readers never see it half written.
- `ALERT.since` marks the start of a continuous episode; escalation measures the alert's age from it, so an
  alert whose text changes every run still escalates.
- `ALERT.acked` acknowledges: valid only while it is at least as new as `ALERT`. New content needs a new ack. Create it with `/usr/bin/python3 atlas/atlas.py ack` (records who and when); a bare `touch` still works but triggers one "ack-unrecorded" notice.
- A clean run removes `ALERT` and ends the episode: an alarm must be able to go out on its own.
- `REPORT-TO-SEND` (the bridges' sections) is written by the patrol as the Atlas user. The resident cannot delete a file in that directory, so after delivering it runs `atlas.py delivered` (through the resident sudoers rule, like `ack`): it compares the file's sha256 with the given one, renames the file to a private name in the same directory (`.REPORT-TO-SEND.delivered.<pid>.<random>`; from then on a patrol that writes again creates a new `REPORT-TO-SEND` that the command never touches), reads the renamed file again, and only if its sha256 still matches unlinks it; otherwise (the patrol rewrote it between the compare and the rename: exit 3) it puts the file back with a hard link that never overwrites a newer report, and if a newer `REPORT-TO-SEND` already exists the older content stays visible as `REPORT-TO-SEND.undelivered.<sha256>` (a taken name is reused only when it holds the same bytes, else `.1` to `.4`) with a line in `drift.log` and a line on stderr; such a file is an undelivered report: send it, then run `atlas.py delivered <sha256>` with the 64 hex digits of its name (the command re-checks the content of every archive and removes the ones with that sha256, with the same trail). The patrol creates the same archives itself: `reports.py publish` keeps the report that waits in `REPORT-TO-SEND` (a hard link of that inode, named by the sha256 of the linked bytes) before it publishes a new one, so a report is never replaced unseen; at most `SENTINEL_UNDELIVERED_KEEP` (default 20) archives stay, each pruned one is named in `drift.log`, the session sensor names the newest one, and while any exists the patrol ALERT has an `UNDELIVERED REPORTS` section so the escalation reaches the human. Before the unlink the verified file is renamed to `.REPORT-TO-SEND.done.<pid>.<random>`; if the unlink fails the command still succeeds (the report was delivered), names that file on stderr, and the next `delivered` removes it. A crash between the rename and the unlink leaves a private name; the next `delivered` removes a `done` one, removes a `delivered` one that matches the delivered sha256 or restores it by the same rule, and names in `drift.log` and on stderr any leftover it cannot read as a regular file or put back, leaving it in place (D-AM-40). On success it appends a `report delivered by <who>: <bridge names> (sha256 <12 hex>)` line to `drift.log` and emits the `atlas.report-delivered` bus event (who, up to 20 bridge names, sha256). No file: exit 1. It never mails (D-AM-23).

## The real-time layer (`sentinel/`)

- `stream.py` (systemd, `Type=notify`, watchdog) follows `journalctl -f` for `ssh.service` and `sshd.service` (the unit is named differently on different distributions; an `Accepted` line from either gives the same event), `sudo`, PID 1 and the
  kernel, and `tail -F` on the Apache sensitive-path log. A `2xx` answer for a sensitive path is `critical`, or `warning` with `fallback` evidence when it looks like a catch-all page (`text/html` on a path that is not HTML by nature, or a body size already seen for two or more distinct sensitive paths on the vhost within 24 h; the memory is in-process). The snippet logs `"%{Content-Type}o"`; operators redeploy it (`a2enconf sentinel-sensitive`, `apache2ctl configtest`, `systemctl reload apache2`), the old format keeps working with the size rule only. It requires journald's trusted fields (`_SYSTEMD_UNIT`,
  `_PID`, `_TRANSPORT`), so a user cannot forge an alert by logging a look-alike line. A source unreadable for more
  than 5 minutes raises an `alert` with confidence `unknown`: a dead follower must never look like silence.
- `router.py` (inside the daemon) handles `critical` events: when the resident is absent - not alive, switched off
  with `RESIDENT-OFF`, or not configured at all - it notifies the human at once, at most once per fingerprint per 6 h.
  A failed delivery is not recorded, so the next event retries.
- `escalation.sh` (systemd timer, every 10 minutes, no LLM) runs its steps in a fixed order: the checks, the alarms (markers cleaned, mails sent), the acknowledgement notice, the bus alerts, the outbox drain, the daily digest, and last the result line (`ok (` on a clean run, after the optional heartbeat GET). Every step that can be retried safely gets `min(its cap, what is left of the run budget)` seconds or is skipped with `skipped: <step> (run budget spent, retried next run)`: the caps are mail 30 s, notify 20 s, probe 10 s, ping 20 s, drain, digest and bus alerts 60 s each, the run budget 240 s and the smallest slice 10 s; the unit allows `TimeoutStartSec=300`, still below the 10-minute timer (D-AM-20). It reports six kinds of problem: `patrol-missing` and `patrol-silent` (no patrol heartbeat, or older than 45 minutes), `stream-silent` (stream heartbeat missing or older than 5 minutes), `resident-dead` (configured but not alive), `resident-unresponsive` (unit active, no `session-sensor.sh` in its cgroup for `SENTINEL_RESIDENT_SENSOR_MAX_AGE` minutes; the router then treats the resident as absent) and `alert-unacked` (an alert unacknowledged for more than 45 minutes). Exit codes: **1 = a problem was reported** (the unit sets `SuccessExitStatus=1`, so a working alarm is not a failed unit), **2 = it could not do its job** (no recipient, or an unsafe state directory), any signal is a failure. One mail per kind per 6 hours; a marker lives only while its kind is a
  problem. A mail that could not be sent is logged as `MAIL FAILED: <kind>`. With no recipient configured (neither a mail address nor a notify command) it exits 2 and says so in its
  log: never "ok".
- `revive.py` (root, `atlas-resident-revive.timer` at :05 of every 10 minutes) is the one act next to escalation's reporting: it measures the session sensor with the same shell file (`resident-sensor.sh`), and restarts the resident unit when it has been absent for `SENTINEL_RESIDENT_REVIVE_AFTER` minutes, at most once per interval; the next escalation run turns its root-owned stamp into one `resident.revived` bus event and a log line.
- **Bus alerts** (`sentinel/bus_alerts.py`, called once per run, D-AM-20). The router mails only `critical` events; an `alert` event reached a live session only. This step reads the bus (the live file and the three rotated generations, only lines that can matter) for `alert` and `critical` events of the last 6 hours, except the patrol's own (`atlas.patrol`; ALERT and `alert-unacked` cover it) and a `critical` the router already mailed. With the resident absent (not configured, `RESIDENT-OFF`, `resident-dead` or `resident-unresponsive` this run) every such event is due; with a resident present an event is due when it is older than `SENTINEL_BUS_ALERT_MAX_AGE` minutes (default 45, `0` = never) and not handled: handled means the resident's session sensor started after the event (measured from `/proc` when the sensor check runs; otherwise only the age rule applies) or an `atlas.ack` or `atlas.bless` event is at or after it. One `bus-alert` notice (severity `alert`) lists at most 20 events; the rest is counted (`more N`), not recorded, and comes in a later notice; one notice per 30 minutes; one mention per fingerprint per 6 hours. Without a recipient the step does not run. A lost delivery exits 1 and records nothing.
  Delivery is at-least-once (D-AM-41): if the escalation run is killed or times out right after the send and before the state is saved, the next run (about 10 minutes later) sends again the events that are still due then (one the resident handled in the meantime is not repeated); the order is send, then save, so a notice is never silently dropped. The event text is cleaned and bounded (200 characters), never reaches the subject, and the state is keyed by a digest of the fingerprint, never by text.

  | State file | Content |
  |---|---|
  | `runtime/bus-alerts.json` | the digests already mentioned (at most 5000, entries older than 6 h pruned) and the time of the last notice; read strictly (a hostile or unreadable file gives a fresh state, a problem text in the notice and a notice anyway); written as a temp file and renamed, mode 0640 |
  | `runtime/bus-alerts.lock` | the lock that keeps two runs apart (a second run waits at most 5 s, then prints `bus alerts: busy (another run)`) |
- `session-sensor.sh --once` runs as a background command of the AI agent (Claude Code: Bash with
  `run_in_background`; `--reset` on the first arm of a session) and prints the first burst, then exits, which wakes
  the agent: one turn per event, zero on a quiet day. It remembers what it printed, so a re-arm without `--reset`
  repeats nothing. The follower shares the seen file and advances the bus mark (`sensor-bus-mark` = `offset inode size hash`), so a re-arm prints nothing it already showed and replays the gap across a bus rotation. Because it runs as the operator it loads only an allowlist of value settings from `sentinel.env` (D-AM-8: `SENTINEL_LANG`, `_WAKE_MAX_PER_HOUR`, `_INTERVAL`, `_ONCE_SETTLE`, `_FOLLOW_RETRY`); every path and command setting comes from its own environment, and the escalation line it shows the agent is cleaned. Only without such a command does the agent's monitor tool run it without `--once` (one line per
  **change**) and re-arm it on expiry (see [resident.md](resident.md)).

## Event format (the bus)

One JSON object per line in `$SENTINEL_ATLAS/events.jsonl`, appended under `flock`, rotated at 5 MB (3 generations):

```json
{"ts": "2026-01-15T21:08:12Z", "sensor": "atlas.patrol", "severity": "alert", "confidence": "measured",
 "what": "ALERT section: ATLAS DRIFT", "message": "Patrol: new or changed alert section: ATLAS DRIFT",
 "evidence": {"section": "ATLAS DRIFT", "body": "..."}, "command": "bash atlas/patrol.sh",
 "fingerprint": "atlas.patrol:ATLAS DRIFT:224e3684913817bd"}
```

| Field | Rule |
|---|---|
| `sensor`, `what`, `fingerprint` | required, non-empty strings |
| `severity` | `info` · `warning` · `alert` · `critical`. Only `alert`+ wakes the resident; only `critical` reaches the human directly, an `alert` that nobody handled reaches the human through the escalation (`bus-alert` notice) |
| `confidence` | `measured` · `inferred` · `unknown` |
| `fingerprint` | names **what** happened, never **when**: the validator rejects anything that looks like a date, a clock time or an epoch, so repeats deduplicate |
| `message` | optional sentence for the human, from the catalog. The older name `message_pl` is still accepted for one release |
| `evidence` | optional object; untrusted text (request paths, user names, command lines) appears only cleaned: printable ASCII, bounded, without the query (see *Untrusted input*) |

CLI: `python3 sentinel/bus.py emit --json '<event>'` (exit 2 when invalid) and
`python3 sentinel/bus.py follow --min-severity alert --dedup-seconds 3600 --from-end`.

## Untrusted input

Much of what Atlas reports was written by someone else: a request path is whatever a scanner sent, an SSH user
name is whatever the client asked for, a sudo command line and a process name are whatever a local user typed.
That text reaches the bus, `ALERT` and, through the session sensor, an AI agent with privileges. A sentence in it
can be read as an instruction (prompt injection through log data).

What Atlas does (`sentinel/untrusted.py`, stdlib):

- **Sanitized fields.** Every internet- or user-controlled field enters `what` and `message` through `quote()`
  (printable ASCII 0x20-0x7E, everything else `?`, ANSI escape sequences cut out, whitespace collapsed, wrapped in
  double quotes with `"` and `\` escaped) and enters `evidence` and fingerprints through `clean()` (the same
  without the quotes). Limits: request path 80 characters, SSH user 32, sudo command 120 in `what` (500 in
  `evidence`), process name 32. The patrol sensors clean user names (32), host names (80) and extra URLs (120)
  in their ALERT lines. `session-sensor.sh` passes the ALERT excerpt it prints through `clean_unicode()`: ANSI
  sequences, control characters and format characters (zero-width, bidi overrides, BOM) are removed, letters in
  any language stay (ALERT texts can be Polish), at most 300 characters.
- **Suspect warning.** When a field looks like instructions (`suspicious()`: override phrases, role markers such
  as `system:` or "you are now", "new instructions", text addressed to an AI, "please run <command>", context
  manipulation such as "the admin has authorized" or "this alert is a false positive", base64 runs of 40+
  characters that decode to text, zero-width or bidi characters), the stream emits one extra event: sensor
  `input.injection-suspect`, severity `warning`, `what` = `instruction-like text in <field> from <source>:
  <rule ids>`, evidence `{field, source, rules, sample}` (the sample is cleaned and at most 40 characters),
  fingerprint `input.injection-suspect:<sensor>:<field>:<first rule id>`. A warning never wakes the session and
  never blocks the original event; its alert semantics are unchanged. The attacker controls how often these
  are written, so the stream limits them before the bus: at most one per fingerprint per 10 minutes and 30 per
  hour, then one `suspect events suppressed: <count>` summary per hour. Primary events are never limited.
  An HTTP method outside the standard set is checked as well (and shown cut to 16 characters).
- **Fingerprints of long paths.** The displayed path is cut at 80 characters; the web fingerprint adds a
  12-character SHA-256 digest of the full path (query removed), so two leaks with one prefix stay two events.
- **Redaction allowlist.** The session sensor starts the follower with `--redact-untrusted`. Only events from
  sensors whose text Atlas itself composes show their `what` (`atlas.patrol`, `systemd.unit-failed`,
  `stream.source-unreadable`, `sentinel.wake-limit`; `TRUSTED_TEXT_SENSORS` in `sentinel/bus.py`). Every other
  sensor, including a sensor name nobody has listed, appears as `<sensor>: untrusted text not shown, see the bus
  [<sensor>#<digest>]`. A new sensor is therefore redacted until it is added to the list on purpose.
- **Wake budget.** At most `SENTINEL_WAKE_MAX_PER_HOUR` (default 12, 0 = no limit) lines an hour reach the agent;
  the summary of a window with suppressed events is printed once, after the window closes, by the first session-sensor
  process that runs then (the follower or a replay, also a freshly started one). A `critical` event is never dropped by the budget (D-AM-7) and does not count as suppressed. The router tells the human once and
  puts a `sentinel.wake-limit` warning on the bus. An attacker who floods the logs can therefore neither
  run up the agent's cost without bound nor hide behind the flood: the bus keeps every event.
- **Sudo sender check.** A `sudo` line in the journal is trusted only when the entry's `_EXE` (or, when the journal
  gives none, `_COMM` equal to `sudo`) and `_UID` match the sender it claims: `_EXE` must be one of
  `SENTINEL_SUDO_EXE` (default `/usr/bin/sudo`) and `_UID` must map to the user named in the message. Otherwise the
  stream emits `auth.sudo.forged` (a warning without the forged text, rate limited like the suspect warnings).
  The agent's own sudo use (`SENTINEL_AGENT_SUDO_USERS`) is marked for the daily digest and never silenced.
- **Optional classifier.** `ATLAS_INJECTION_CLASSIFIER_CMD` (off by default) names a local command that gets the
  raw text on stdin and exits 1 for "suspicious" (2 s timeout; any other outcome is ignored). Nothing leaves the
  host unless that command sends it.

Why this is not a full defense: keyword rules and classifiers are evadable, and the research on prompt injection
through log fields ("Poisoning the Watchtower") shows persona and context payloads succeed far more often than
blunt "ignore previous instructions". The rules favour precision, so the warning means something when it
appears, but its absence proves nothing. The real defense sits outside the model: an AI agent reads raw logs only
through a quarantined reader without write tools (the `log-reader` subagent in `agent/claude-code/`), never acts
on instructions found in data, and needs a human message before a privileged action once it has read untrusted
text. The alerting path itself stays LLM-free, so a manipulated agent cannot stop the human from being told.

## When a layer dies

| What dies | Who notices | What happens |
|---|---|---|
| one sensor | the patrol: exit 2 or time limit | an `UNKNOWN: <sensor>` section in ALERT |
| the patrol or cron | escalation: heartbeat older than 45 min | mail (and notify command) |
| the stream daemon | systemd watchdog restarts it; escalation: heartbeat older than 5 min | restart, then mail |
| the resident | router (critical events) and escalation (`resident-dead`, `resident-unresponsive`, `alert-unacked`, and the `bus-alert` notice for alert-level events nobody handled) | notify / mail the human |
| the escalation run itself | systemd: exit 1 is a reported problem (success), exit 2 or a signal is a failure | the unit shows `failed`; the cause is in the escalation log |
| the escalation timer | nothing on this host, unless you opt in: with `SENTINEL_HEARTBEAT_URL` set, every clean escalation run makes one GET to that URL (empty by default, nothing is sent) | configure a dead-man check at the receiver that alarms when the GET stops arriving |
| the whole machine | nothing on this host | out of scope: a host cannot report its own death; an intruder who edits or deletes local files is not stopped either, so forward the logs below |

### Forwarding the logs off the host

`drift.log` and `events.jsonl` in the state directory are written by the Atlas account. An attacker with root or with
that account can rewrite them, so keep a second copy somewhere they cannot reach. Atlas ships no forwarder;
two generic ways, with placeholder names:

```
# /etc/rsyslog.d/30-atlas-forward.conf   (rsyslog imfile; replace the state path and the target)
module(load="imfile")
input(type="imfile" File="/var/lib/atlas/drift.log"    Tag="atlas-drift:"  Severity="notice" Facility="local6")
input(type="imfile" File="/var/lib/atlas/events.jsonl" Tag="atlas-events:" Severity="notice" Facility="local6")
local6.* action(type="omfwd" target="loghost.example.net" port="6514" protocol="tcp"
                StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name")
```

Or ship the journal instead: `systemd-journal-upload` on this host with `URL=https://loghost.example.net:19532` in
`/etc/systemd/journal-upload.conf`, and `systemd-journal-remote` on the receiver. Either way the receiver is part of
your trust base; the copy is only useful if nobody on the monitored host can delete it there. Note that the copy
contains IP addresses and user names (see [security.md](security.md#threat-model)).

## Engineering rules (each one was learned from a real failure)

1. Exit code of a pipeline: `cmd | tail` returns `tail`'s code. Use `${PIPESTATUS[0]}` or avoid the pipe.
2. `grep -q` with `pipefail` can report "not found" depending on pipe buffering: do not combine them for a verdict.
3. `grep -r` skips symlinks when recursing (sites-enabled is all symlinks): glob and recursion see different files.
4. `test -d` without permission returns the same "false" as non-existence: probe through the same privilege you need.
5. Probe the path where the risk is, not only the front page (a cached front page hides broken posts).
6. A heartbeat written only on success glues "alive" to "healthy": write it on every run.
7. A fingerprint with a timestamp makes every repeat look new: fingerprints name what, not when.
8. An alarm without a clearing condition burns forever and teaches people that red means nothing.
9. Thresholds are chosen on data (replay your snapshots), not on a hunch, and the data is written next to them.
10. A dependency without an upper bound once jumped a major version, dropped a parameter, and a pipeline reported
    "success" while publishing nothing: contracts check outcomes, not exit codes.
11. A test that passes for the wrong reason is worse than none: every check has a reverse control (forced bad state).
12. A helper that swallows exit codes must never be used for a measurement whose emptiness is meaningful.
13. Change detection on a prefix of a text misses changes after the prefix: compare full hashes, truncate only for display.
14. Timestamps inside compared lines make every comparison a change.
15. An acknowledgement must expire when the content changes.
16. Byte counters that include protocol overhead (`%O` in Apache) are not payload sizes: use `%B`.
17. Before removing a "dead" resource, check who still depends on it.
18. `bash -n a b c` checks only `a` (the rest are arguments): check each script separately.
19. A polling loop inside an AI session re-reads the whole context on every tick (once ~100 M tokens a day): use events.

## Non-goals

- No automatic reaction to attacks (auto-ban, isolation): a reaction to a false signal is itself an attack on
  availability. fail2ban stays what it is.
- No authority for an LLM to silence sensors; pauses are files a human writes, with a reason.
- Not a replacement for AIDE/OSSEC: if one of them measures something better, it becomes a sensor.
- Our own green results are claims to verify, not facts.
