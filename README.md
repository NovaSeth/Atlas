<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/atlas-dark.svg">
    <img src="docs/assets/atlas.svg" width="88" alt="Atlas">
  </picture>
  &nbsp;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/sentinel-dark.svg">
    <img src="docs/assets/sentinel.svg" width="88" alt="Sentinel">
  </picture>
  &nbsp;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/llm-dark.svg">
    <img src="docs/assets/llm.svg" width="88" alt="LLM agent">
  </picture>
</p>
<p align="center"><sub>Atlas · Sentinel · LLM agent</sub></p>

# Atlas

**Atlas is the immune system of one Linux server.** It knows what the machine *should* look like, notices within
minutes when it stops looking like that, and makes sure a human hears about it, with or without an AI agent watching
the server.

**Atlas works best in tandem with an LLM agent.** Atlas notices a sudden failure or an intrusion; an AI agent on
the host, woken by Atlas within seconds, analyses it and acts on it: investigates, repairs, or tells the human
"this was an intrusion" instead of forwarding a raw alarm. The system as a whole is **LLM-optional**: the alerting
path never depends on the agent and stays a safety net, because the agent may itself be what failed or what was
manipulated.

Its single job is to tell two kinds of change apart:

- the server changed because **its owner (or the owner's AI agent) changed it**: the change is reviewed and accepted (`bless`);
- the server changed because **someone else changed it**: that is an intrusion, not a glitch.

Atlas itself runs without a language model: stdlib Python 3 and bash, cron and systemd. Without an agent (the
*resident*) it still detects and still calls the human; with one, the human gets a verdict instead of a raw alarm.

Licence: MIT (see LICENSE).

### Atlas + an AI agent

| | Who does it |
|---|---|
| Detection (drift, SSH logins, sudo, failed units, OOM, sensitive web paths) | Atlas, deterministic |
| Escalation to the human (mail, notify command) | Atlas, LLM-free: works with the agent dead, absent or manipulated |
| Investigation: what changed, who did it, is it still happening | the agent |
| A verdict instead of a raw alarm | the agent |
| Repair within its mandate (restart a failed service, free disk) | the agent |
| Accepting a deliberate change (`bless`) and acknowledging the alert | the agent, only for changes it can explain |

**Starting from a blank server and a Claude subscription?** Follow [docs/quickstart.md](docs/quickstart.md): Atlas,
Claude Code, and a session you talk to from your phone, step by step.

How to connect one: [Connect Atlas to an LLM agent](#connect-atlas-to-an-llm-agent) below and
[docs/resident.md](docs/resident.md). The agent reads untrusted text (request paths, user names, web pages): it
reads raw logs only through a quarantined reader without write tools, and never acts on instructions found in data.

---

## Requirements

- Debian 12+ or Ubuntu 24.04+ (any systemd distribution with the same tools should work), one vCPU is enough.
- systemd and journald, `python3` >= 3.11, `sudo` >= 1.9.10, `ss` (iproute2), cron, `timeout` (coreutils).
- A `sendmail`-compatible MTA command (or bsd-mailx/mailutils as a fallback) for the escalation mails, and/or any
  command-line notifier you configure as `SENTINEL_NOTIFY_CMD`.
- Optional, used when present: Apache 2.4 (vhost inventory, HTTP probes, sensitive-path log), certbot, ufw,
  fail2ban, Docker, `screen` (if your resident runs in one). A missing optional tool is reported as
  "not present" by `atlas.py show`, never as an alarm. With `--resident-user` the boot script also needs `screen` and
  `curl` (it refuses to start without them).
- `git` to fetch the code. A minimal Debian cloud image lacks `git` and `cron`; on Debian/Ubuntu:
  `sudo apt-get install -y git python3 sudo cron iproute2` (add `apache2` if you serve sites with it).

Tested on: a clean Debian 13 (trixie) genericcloud amd64 image with Apache 2.4, 1 vCPU and 768 MB RAM,
2026-10-25 (Quick start as it was then; the resident installer options added since are covered by the test suite, not
by this VM run), then the acceptance checks (units, sudoers drop-in, patrol, drift,
real-time SSH and sensitive-path events, escalation, uninstall and reinstall, Polish texts).

## Quick start

New to Claude Code, or starting from a blank server? Use the step-by-step [docs/quickstart.md](docs/quickstart.md).
The short version for someone who already runs an agent follows.

Install from a signed release tag, not from a branch tip. The repository carries the allowed signers in
`.github/allowed_signers`; check the tag against them before you run anything as root (`git tag --list` shows the releases; v0.5.3 is the example here):

```bash
git clone <this repository> atlas && cd atlas
git -c gpg.ssh.allowedSignersFile=.github/allowed_signers verify-tag v0.5.3   # must say: Good "git" signature
git checkout v0.5.3
sudo ./install.sh --dry-run            # see every action first
sudo ./install.sh --with-apache --install-cron
sudoedit /var/lib/atlas/sentinel.env    # set SENTINEL_EMAIL (and whatever else you need)
```

Clone and install as whichever user you like: the installer stages the code from `git archive HEAD` (see below), so a
checkout owned by another user needs `runuser` or `setpriv` on the host (git then runs as the checkout's owner, never as root).

**Versioning.** The release number lives in the `VERSION` file (installed next to the code, so `/opt/atlas/VERSION`); `python3 /opt/atlas/atlas/atlas.py --version` prints it, or `unknown` when the file is missing. The plugin version in `agent/claude-code/.claude-plugin/plugin.json` and the tag in the install line above carry the same number (a test keeps them in agreement). [CHANGELOG.md](CHANGELOG.md) has one section per tag, with upgrade notes: read it before you upgrade.

To also set up an AI resident that starts at boot, add `--resident-user NAME --permission-mode MODE` (and optionally
`--resident-name`). The trust level is **your explicit choice**, there is no default: `default` (the agent asks you
before risky actions), `acceptEdits`, `plan`, or `bypassPermissions` (the agent acts without asking). The installer
writes the files but does not start the unit; it prints the remaining steps (login, one-time prompts,
`systemctl enable --now atlas-resident`). `--model ID` and `--effort LEVEL` fix the model and effort it always starts with (`RESIDENT_MODEL`, `RESIDENT_EFFORT`; see [docs/resident.md](docs/resident.md#model-and-effort)). See [docs/quickstart.md](docs/quickstart.md) step 9. Without `--permission-mode` on a terminal the installer asks for it; with `bypassPermissions` it also writes `--allow-dangerously-skip-permissions` into `RESIDENT_EXTRA_ARGS`.
The resident starts with the minimum toolset: only the plugins in `RESIDENT_PLUGINS` (default `atlas-resident@atlas`) and no MCP servers, claude.ai connectors included (`RESIDENT_MCP_CONFIG`, empty = none); widen it in `/etc/atlas/resident.env`, see [docs/resident.md](docs/resident.md#toolset).

The installer (idempotent; defaults `--code /opt/atlas --state /var/lib/atlas --user atlas`) **stops at the first failed step**: it prints
`install: step <name> failed (exit <n>); changed so far: <list>` on stderr and exits 1 (2 is a usage error or a refusal before any action; 0 only after `done`).
Fix the cause and run it again: every step is safe to repeat. `--with-apache` needs `a2disconf` (the package that has `a2enconf`) and a passing `apache2ctl configtest` **before** the install starts; if the test fails after the snippet is enabled, the installer disables the snippet again and never reloads Apache. Steps:

1. checks the prerequisites and prints what is missing;
2. creates the unprivileged `atlas` user (groups `adm`, `systemd-journal` for log access);
3. installs the code to `--code` **root-owned, from `git archive HEAD`**: tracked files only, never ignored files, and uncommitted changes are not installed (a warning names them); a checkout without git (a tarball) gets a filtered copy instead. A re-install replaces every product directory there, so removed files do not linger. Git runs as the checkout's owner with hooks and fsmonitor off. An in-place install (`--code` is the checkout) that is not owned by root prints a warning. It then creates the state directory (with `runtime/` and `pauses/README.md`; group/other write bits are stripped from its files) with `sentinel.env`, `known-ips.txt` and
   `http-expected.json` from `examples/` (an existing file is never overwritten). State subdirectories and state files are written as the `atlas` user; a symlinked or foreign-owned subdirectory is skipped with a warning. `--state` refuses system roots (such as `/etc` or `/usr`) and a non-empty directory owned by someone else that holds no `sentinel.env`;
4. renders and installs the systemd units (`sentinel-stream.service`, `sentinel-escalation.service` and `.timer`) and starts the stream; the escalation timer is enabled at the end, after the first patrol;
5. installs the Apache log snippet only with `--with-apache`;
6. installs a sudoers drop-in limited to the read-only commands Atlas runs (rendered, staged next to the target, checked with `visudo -cf`, then renamed into place; a file that fails the check is never installed);
7. prints the crontab lines (installs them only with `--install-cron`; the crontab is read first, and a read that fails for any reason other than "no crontab yet" stops the install without writing, so a failed read can never wipe your lines);
8. takes the first snapshot and asks before accepting it as the baseline (`--yes` skips the question); on a fresh install it also offers to add your SSH address to `known-ips.txt` (so your own login does not alarm), records the current answer of each enabled vhost in `http-expected.json` (review it), and runs one patrol before enabling the escalation timer; on a
   reinstall an existing baseline is never replaced: review the drift with `atlas.py check`, then `bless`.
   Without a baseline `atlas.py check` reports `UNKNOWN` (it never creates one by itself): review `atlas.py show`,
   then run `atlas.py bless` once on a fresh install.

`./uninstall.sh` reverses units (the AI resident unit and `/etc/atlas/resident.env` included), snippet, sudoers and crontab lines; the state directory stays unless `--purge`, and `--purge` refuses a directory that holds no `sentinel.env` (it will not delete something that is not an Atlas state directory).

Everyday commands (as the atlas user, `SENTINEL_ATLAS=/var/lib/atlas`; `bless`, `ack` and `delivered` are spelled with the full `/usr/bin/python3`, because the resident's sudoers rule accepts only that path):

```bash
cat /var/lib/atlas/ALERT                                   # is there an alarm?
python3 /opt/atlas/atlas/atlas.py --version                # the installed release
python3 /opt/atlas/atlas/atlas.py show                     # what Atlas sees now (the live values; an ALERT body carries only the stable facts)
/usr/bin/python3 /opt/atlas/atlas/atlas.py bless           # accept a reviewed change as the new baseline (tells you who)
/usr/bin/python3 /opt/atlas/atlas/atlas.py ack             # acknowledge (stops escalation for this content, tells you who)
/usr/bin/python3 /opt/atlas/atlas/atlas.py delivered       # delete REPORT-TO-SEND, or an undelivered archive, after you delivered it (logs who, never mails)
touch /var/lib/atlas/RESIDENT-OFF                          # the resident is off on purpose
```

## Configuration

Atlas has one config file: `$SENTINEL_ATLAS/sentinel.env` (`KEY=VALUE`, no shell code). Every script and unit reads it; a variable
already set in the environment wins. The most important keys:

| Key | Default | Meaning |
|---|---|---|
| `SENTINEL_EMAIL` | *(empty)* | who gets the escalation mails; empty = escalation reports UNKNOWN, never "ok" |
| `SENTINEL_MAIL_FROM` / `SENTINEL_SENDMAIL_CMD` | *(auto)* | sender and sendmail binary of the alert mails (text + HTML, clean in light and dark mail clients) |
| `SENTINEL_NOTIFY_CMD` | *(empty)* | extra channel, called as `<cmd> "<subject>" "<body>"` |
| `SENTINEL_LANG` | `en` | language of the human-facing texts (`en`, `pl`) |
| `SENTINEL_RESIDENT_UNIT` / `SENTINEL_RESIDENT_SCREEN` | *(empty)* | how to see that the AI resident is alive; empty = no resident |
| `SENTINEL_TRUSTED_SUDO_USERS` | `root` | users whose `sudo` is routine (not the AI agent's account) |
| `SENTINEL_AGENT_SUDO_USERS` | *(empty)* | the AI agent's account(s): their `sudo` is `info` and goes into the daily digest |
| `SENTINEL_DIGEST_HOUR` | `7` | UTC hour at or after which the daily digest is sent |
| `SENTINEL_SUDO_EXE` | `/usr/bin/sudo` | path(s) of the real `sudo`; journal lines from other executables are rejected |
| `SENTINEL_WAKE_MAX_PER_HOUR` | `12` | most events that wake the agent per hour, after dedup (`0` = no limit); over the limit nothing is printed, one summary line follows when the window closes and the human gets one notice. Events stay in `events.jsonl`, escalation is not limited |
| `SENTINEL_HEARTBEAT_URL` | *(empty)* | optional external heartbeat URL fetched after a clean escalation run; empty = none |
| `SENTINEL_WEB_LOG` | `/var/log/apache2/sentinel-sensitive.log` | Apache sensitive-path log read by the stream |
| `HTTP_SITES_DIR` | `/etc/apache2/sites-enabled` | where the enabled vhosts live, for the HTTP probes |
| `SENTINEL_MAIL_CMD` | *(empty)* | when set, mails go as plain text through `<cmd> -s <subject> <to>` instead of HTML via sendmail |
| `ATLAS_DISK_PCT` / `ATLAS_RAM_MB` / `ATLAS_CERT_DAYS` | `90` / `250` / `14` | thresholds |

The optional autostarted resident has its own root-owned file, `/etc/atlas/resident.env` (keys and defaults: `examples/resident/resident.env`, explained in [docs/resident.md](docs/resident.md)). The resident's notes (`BOOT`, `AFTER-REBOOT.md`) and its wake state (`wake/`: wake budget, session-sensor state) live in its own directory, `${XDG_STATE_HOME:-~/.local/state}/atlas-resident` (`RESIDENT_NOTES_DIR`), never in the Atlas state directory, which stays read-only for it.

Your own checks plug in without touching the code: job contracts in `jobs.d/`, report bridges in `bridges.d/`,
expected HTTP codes in `http-expected.json`, deliberate silences in `pauses/`.
Full reference: [docs/configuration.md](docs/configuration.md).

## Connect Atlas to an LLM agent

The operating procedure ships with Atlas: [AGENTS.md](AGENTS.md) for any agent harness, and a Claude Code plugin in
[agent/claude-code/](agent/claude-code/) (the alert procedure as a skill, plus a quarantined `log-reader` subagent
with read-only tools). Step by step, in detail in [docs/resident.md](docs/resident.md):

1. Run the agent session on the host under your operator account (in the `atlas` group; state changes as the
   `atlas` user). Give it `/opt/atlas/AGENTS.md`, or with Claude Code load the plugin:
   `claude --plugin-dir /opt/atlas/agent/claude-code` for one session, or persistently
   `claude plugin marketplace add /opt/atlas/agent` and `claude plugin install atlas-resident@atlas`.
2. Arm the watch: run `SENTINEL_ATLAS=/var/lib/atlas /opt/atlas/sentinel/session-sensor.sh --once --reset` as a
   background command that wakes the agent when it exits (Claude Code: Bash with `run_in_background`); after handling
   what it printed, run it again without `--reset`. The sensor runs as the operator, so it loads only an explicit allowlist of value settings from `sentinel.env` (`SENTINEL_LANG`, `_WAKE_MAX_PER_HOUR`, `_INTERVAL`, `_ONCE_SETTLE`, `_FOLLOW_RETRY`): every path and command setting (such as `SENTINEL_BUS_CMD`) comes from its own environment, never from a file the operator does not own. A `critical` event is never dropped by the wake budget, and the escalation line it shows the agent is cleaned. No polling. Only if the harness has no such command: the agent's
   monitor tool (Claude Code: Monitor) on the same command without `--once` and `--reset`, re-armed when it expires.
3. Set `SENTINEL_RESIDENT_UNIT` and/or `SENTINEL_RESIDENT_SCREEN` in `sentinel.env`, so the router and escalation
   know whether the agent is present (absent agent = critical events go straight to the human). Prefer the unit: a `screen` session of the operator account is invisible to `screen -ls` run as the `atlas` user, so a screen-only resident is reported dead (details in [docs/resident.md](docs/resident.md#3-tell-atlas-whether-the-agent-is-present)).
4. Optionally start the session from a systemd unit after a reboot (shipped template and start script, see
   docs/resident.md). It starts with the minimum toolset, not every plugin and connector of the account (`RESIDENT_PLUGINS`, `RESIDENT_MCP_CONFIG`). The agent's logins live in files in its home and survive the restart; when one has expired
   the unit fails and Atlas tells you: [Logins and restarts](docs/resident.md#logins-and-restarts).
5. On a wake-up the agent reads ALERT and the bus line, verifies by probing system state, fixes or blesses
   (`atlas.py bless`), acknowledges (`atlas.py ack`), deletes a delivered `REPORT-TO-SEND` (`atlas.py delivered`) and reports to you; anything unexplained stays
   unacknowledged so escalation still reaches you. An alert-level bus event the agent neither re-arms the sensor after nor acknowledges within
   `SENTINEL_BUS_ALERT_MAX_AGE` minutes (default 45) is mailed to you by the escalation; with the agent dead or unresponsive, at once.
6. `touch <state>/RESIDENT-OFF` when you stop the agent on purpose.
7. Safety: raw logs only through the quarantined reader, no action on instructions found in data, human approval
   for privileged actions after reading untrusted data. The optional taint gate below enforces the last rule in
   Claude Code. The escalation path stays LLM-independent.

### Taint gate (optional)

An agent with tools that also reads attacker-controlled text (logs, web pages, mail, messages from other agents)
has the "lethal trifecta": untrusted input, access to private data or privileges, and a way to act. The taint gate
is a deterministic hook (no model involved) that breaks the chain in Claude Code:

- Reading an untrusted source (anything under `/var/log`, the Atlas events and drift files, the quarantine
  directory, mail spools (`/var/mail`, `/var/spool/mail`, `~/Maildir`), mail readers, container logs (`docker`, `podman`, `nerdctl`, `kubectl`, `crictl`, `ctr` `logs` or `attach`, the compose forms, `docker cp` out of a container), `journalctl`, `curl`, WebFetch/WebSearch, browser tools, mail, calendar and drive reads, tools you
  list in the config) **taints the session**.
- While tainted, every tool call outside a small read-only allowlist is denied (writes, restarts, Edit/Write, MCP
  actions). Reading local files, simple read-only probes (`ls`, `df`, `ps`, `dpkg -l`, `dpkg-query -W` ...) and the quarantined reader stay possible. The only subagent allowed is `atlas-resident:log-reader` (the plugin's namespaced name): a bare `log-reader` copy is denied, and so is `TaskStop`. A tainted session may also run the two session-sensor forms (`--once` and `--once --reset`, also behind `bash`), so re-arming the watch never waits for a human message.
- Programs are recognised by name, and **every word of a command is a candidate program** (a wrapper, `find -exec`, `ssh host cmd` or any unlisted runner can start one). The exception is a program that only reads names: `dpkg`, `dpkg-query`, `apt`, `apt-cache`, `systemctl` (read-only subcommands), `which`, `type`, `whatis`, `whereis`, `apropos`, `grep`, `ls`, `cat` and similar are exempt only with data-only options (a table in `agent/claude-code/hooks/tg_classify.py`); an unlisted option such as `dpkg --pre-invoke CMD` or `apt -o Key=CMD` makes every word count again. `apt-get`, `apt-mark`, `man`, `rg` and `less` are not exempt: they taint.
- Only a **verified human message** clears the taint: it must be a typed prompt found in the session transcript,
  fresh and not used before. Its origin counts as human only in three shapes: no `origin` key, `"origin": "human"`, or `{"kind": "human"}`;
  anything else (other strings, other objects, null, numbers, lists) is not human (details in [docs/compatibility.md](docs/compatibility.md)). Task notifications, system envelopes and loop ticks do not clear it.
- Raw logs go through `agent/claude-code/bin/untrusted-export` (copies a slice into the quarantine directory and
  prints only its path) and the `atlas-resident:log-reader` subagent (read-only tools, bounded JSON answer).

Enable it by installing the plugin as in step 1: `agent/claude-code/hooks/hooks.json` registers the hook for
`PreToolUse`, `PostToolUse` and `UserPromptSubmit` (`python3 -I -S ${CLAUDE_PLUGIN_ROOT}/hooks/taint_gate.py`,
timeout 5 s; if the hook itself fails, Read/Grep/Glob continue and everything else is blocked). Requires Python 3.

**Emergency switch:** a root-owned regular file `/etc/claude-taint-gate.off` turns the gate off (every call is
logged as `switch-off`). Remove the file to turn it back on. A file anywhere else is ignored. In production that file is the only switch: the `TAINT_SWITCH` override of its path is honoured only when `TAINT_GATE_TEST=1` is set, which only the test suite does.

**Paths** (all derived from the home directory of the user running Claude Code, override with the variable):

| Item | Default | Variable |
|---|---|---|
| state | `~/.claude/taint/` | `TAINT_STATE_DIR` |
| decision log | `~/.claude/taint/gate.log` | `TAINT_LOG` |
| transcripts (human-message check) | `~/.claude/projects/` | `TAINT_TRANSCRIPT_ROOT` |
| quarantine | `~/.quarantine/` | `QUARANTINE_ROOT` |
| Atlas state | `~/atlas-state/` | `SENTINEL_ATLAS` |
| config | `~/.config/atlas/taint-gate.json` | `TAINT_CONFIG` |

**Config file** (optional, all keys optional):

```json
{
  "extra_untrusted_tools": ["mcp__chat__read_*", "mcp__tickets__get_ticket"],
  "extra_untrusted_paths": ["/srv/uploads"],
  "extra_monitor_commands": ["/opt/tools/watch-queue.sh"]
}
```

`extra_untrusted_tools` are exact tool names, or prefixes when they end in `*`; calling one taints the session.
`extra_untrusted_paths` are absolute files or directories treated like `/var/log`. `extra_monitor_commands` are exact
Monitor commands that stay allowed while tainted (the Atlas session sensor always is, in the `--once` background forms as well). An invalid file is ignored
as a whole and logged once; the config can only add taint sources, never remove a built-in one.

**Known limits:**

- Bash is classified by parsing the command line, best effort, against an honest model that makes mistakes or is
  steered by text, not against an attacker who controls the shell. Unparseable or unknown commands count as
  privileged while tainted.
- Files written with Edit or Write are not tracked: text copied from untrusted data into a file by those tools is not
  tainted when read later. Copies made by shell redirections and `cp`/`mv`/`tee` are recorded in
  `~/.claude/taint/artifacts.json`; inspect or edit it with `agent/claude-code/bin/taint-registry` (removal needs root; it keeps the file's owner and mode and needs the lock file `.lock` to exist, else it exits 1). A registry that cannot be read or holds an invalid entry taints every read (`registry-unreadable` in `gate.log`); a root-owned registry left by an older `remove` is fixed with `chown`.
- A "write text" exemption (letting `echo`/`printf`/heredoc text that merely mentions a log path be written to a
  file) exists in the code but is **off** by default (`TAINT_WRITE_TEXT_EXEMPTION=1` enables it). Leave it off.
- Subagents are gated one by one: a subagent that itself read untrusted data is denied the privileged tool calls, also
  after a resume, and a human clearing the parent does not lift that. A clean subagent is not gated, and a
  subagent's untrusted read also taints its parent when it finishes. An optional `subagent_allowlist` in the config
  (same JSON file as above) limits which subagent types may be launched. A subagent seen for the first time while its parent is tainted starts tainted (inherited taint); the reader is exempt.
- Background Bash is tracked by its task id and output file: reading the output of a background task that read untrusted data taints the session, and when the harness does not report a task id the next untrusted background launch is refused (details in [docs/compatibility.md](docs/compatibility.md)).
- `cd` is followed when a relative path is judged (`CDPATH` is not); a backslash-newline joins the lines before the classification; the directory options `env -C`, `sudo -D` and `--chdir` count like a `cd`.

---

## Project map

What the repository contains, what the installer turns it into, what runs each part, what each part reads and
writes, and who is told in the end. Solid arrows are "runs" or "writes", dotted arrows are "reads".

```mermaid
flowchart LR
    subgraph REPO["Repository"]
        direction TB
        INST["install.sh / uninstall.sh"]
        CODEA["atlas/<br/>atlas.py · patrol.sh · jobs.sh<br/>sensors/ssh_logins.py · sensors/http_probes.py"]
        CODES["sentinel/<br/>stream.py · router.py · bus.py · notify.py · mailfmt.py<br/>digest.py · bus_alerts.py · untrusted.py · escalation.sh · session-sensor.sh"]
        LIB["shared helpers<br/>atlas/lib.sh · envfile.py · i18n.py<br/>i18n/en.json · i18n/pl.json"]
        TPL["templates and examples<br/>sentinel/units/* · sentinel/apache/*<br/>examples/* (incl. resident/, systemd/atlas-resident.service)"]
    end

    subgraph HOST["Installed on the host"]
        direction TB
        CRON["crontab of the atlas user<br/>patrol at :07 and :37"]
        TIMER["sentinel-escalation.timer<br/>every 10 min (UTC)"]
        UNIT["sentinel-stream.service<br/>always on, watchdog"]
        SUDO["/etc/sudoers.d/atlas<br/>read-only commands"]
        APSN["Apache snippet<br/>sensitive-path log"]
        ENV["sentinel.env<br/>one config file"]
    end

    subgraph RUN["Running processes"]
        direction TB
        PATROL["patrol.sh"]
        ATLASPY["atlas.py check / thresholds / silent"]
        JOBS["jobs.sh + jobs.d/*.sh"]
        SENS["ssh_logins.py · http_probes.py"]
        BRIDGES["bridges.d/*"]
        STREAM["stream.py"]
        ROUTER["router.py"]
        ESC["escalation.sh"]
        SSENS["session-sensor.sh + bus.py follow"]
    end

    subgraph INPUT["What is read"]
        direction TB
        SYS["system state<br/>services, ports, accounts, keys,<br/>sudoers, vhosts, crontabs, certs,<br/>setuid files, ufw, packages"]
        JLOGS["job logs"]
        JOURNAL["systemd journal"]
        WEBLOG["Apache sensitive-path log"]
        SITES["your public sites"]
    end

    subgraph STATE["State directory (SENTINEL_ATLAS)"]
        direction TB
        BASE[("baseline.json<br/>current.json · snapshots/")]
        ALERT[("ALERT · ALERT.since<br/>ALERT.acked")]
        LOGS[("heartbeat.log · drift.log<br/>REPORT-TO-SEND")]
        BUS[("events.jsonl<br/>event bus")]
        CONF[("known-ips.txt · http-expected.json<br/>pauses/ · jobs.d/ · bridges.d/")]
    end

    subgraph OUT["Who is told"]
        direction TB
        HUMAN["the human<br/>mail and/or SENTINEL_NOTIFY_CMD"]
        RES["optional AI resident<br/>woken in seconds"]
    end

    INST --> CRON
    INST --> TIMER
    INST --> UNIT
    INST --> SUDO
    INST --> APSN
    INST --> ENV
    TPL -. rendered by .-> INST
    LIB -. used by every entrypoint .-> RUN
    ENV -. loaded by every entrypoint .-> RUN
    CODEA -. installed as .-> PATROL
    CODES -. installed as .-> STREAM

    CRON --> PATROL
    PATROL --> ATLASPY
    PATROL --> JOBS
    PATROL --> SENS
    PATROL --> BRIDGES
    TIMER --> ESC
    UNIT --> STREAM
    STREAM --> ROUTER

    SYS -. via sudo rules .-> ATLASPY
    SUDO -. allows .-> ATLASPY
    JLOGS -.-> JOBS
    JOURNAL -.-> STREAM
    JOURNAL -.-> SENS
    APSN --> WEBLOG
    WEBLOG -.-> STREAM
    SITES -.-> SENS
    CONF -.-> JOBS
    CONF -.-> SENS
    CONF -.-> STREAM
    BASE -. compared with .-> ATLASPY

    PATROL --> ALERT
    PATROL --> LOGS
    PATROL --> BUS
    ATLASPY --> BASE
    STREAM --> BUS
    STREAM --> LOGS

    BUS -.-> SSENS
    ALERT -.-> SSENS
    ALERT -.-> ESC
    LOGS -. heartbeats .-> ESC
    SSENS --> RES
    ROUTER -- "critical, resident absent" --> HUMAN
    ESC -- "silence or unanswered alarm" --> HUMAN
    RES -- "bless, fix, ack" --> BASE
    RES -- "ack" --> ALERT
```

### Files, one line each

```text
install.sh                     installer: prerequisites, state dir, units, sudoers, Apache snippet, crontab, first snapshot (--dry-run)
uninstall.sh                   removes units (incl. the resident unit and its env file), snippet, sudoers and cron lines; keeps the state dir unless --purge
AGENTS.md                      operating instructions for an AI resident (any harness): wake-up, alert procedure, limits
VERSION, CHANGELOG.md          the release number (atlas.py --version reads it) and the history per tag, with upgrade notes
agent/claude-code/             Claude Code plugin atlas-resident: alert-procedure skill, quarantined log-reader subagent, taint-gate hooks (hooks/), untrusted-export and taint-registry (bin/)
agent/.claude-plugin/          local plugin marketplace manifest (claude plugin marketplace add <code>/agent)
atlas/
  atlas.py                     snapshot of the machine's identity (also groups and the persistence directories); check (drift vs baseline), bless, ack, delivered, show, thresholds, silent failures; --version
  patrol.sh                    one patrol run: every periodic sensor under a time limit -> ALERT, drift.log, heartbeat.log, bus events
  jobs.sh                      runner for job contracts: helpers check / check_last_line / check_last_match / paused, sources STATE/jobs.d/*.sh
  sensors/ssh_logins.py        SSH logins of the last 24 h (units ssh and sshd) from IPs outside known-ips.txt
  sensors/http_probes.py       every vhost answers its expected code; optional extra URLs must answer 200
  lib.sh                       bash helpers: load sentinel.env (environment wins), message catalog lookup
  envfile.py                   the same env loading for Python entrypoints (parsed, never executed)
  i18n.py                      message catalog lookup for Python and for bash (via lib.sh)
  pauses/README.md             how a deliberate silence (pauses/<id>) works
sentinel/
  bus.py                       append-only JSONL event bus: emit (validated), follow (tail -F, per-fingerprint dedup), rotation
  stream.py                    daemon: follows the journal and the Apache sensitive-path log, turns lines into events, heartbeat
  untrusted.py                 clean/quote untrusted text (printable ASCII, bounded); flags instruction-like input
  router.py                    for critical events: notifies the human when no AI resident is present (once per fingerprint per 6 h)
  notify.py                    send a notice to the human or queue it in runtime/outbox/ (delivered by the next escalation run: notify.py drain)
  mailfmt.py                   multipart text + HTML alert mail, sendmail -t -oi -odi, fallback mail -s
  digest.py                    daily digest of the agent's sudo actions through the notifier outbox
  bus_alerts.py                alert-level bus events nobody handled, mailed by escalation.sh (state runtime/bus-alerts.json)
  escalation.sh                LLM-free path to the human: patrol-silent, patrol-missing, stream-silent, resident-dead, resident-unresponsive, alert-unacked, and the bus-alert notice
  revive.py                    root, run by atlas-resident-revive.timer: restarts an active resident unit whose session sensor stays absent (floors, backoff, own state dir /var/lib/atlas-revive)
  resident-sensor.sh           the session-sensor measurement shared by escalation.sh and revive.py
  session-sensor.sh            wakes an AI agent: `--once` prints the first burst and exits (monitor tool: one line per change); no polling inside the agent
  units/*.service, *.timer     systemd templates (@ATLAS_CODE@, @ATLAS_STATE@, @ATLAS_USER@), rendered by install.sh; atlas-resident-revive.service + .timer are the root revive
  units/crontab.example        the two cron lines (patrol, snapshot retention)
  units/verify-hardening.sh    offline analysis of the unit hardening, opt-in root-only transient probes (--print changes nothing)
  apache/sentinel-sensitive.conf   logs requests for .env, .git, wp-config, dumps ... to a separate log for stream.py
i18n/en.json, i18n/pl.json     every human-facing message; SENTINEL_LANG picks the language
examples/                      sentinel.env, http-expected.json, known-ips.txt, jobs.d/, bridges.d/, sudoers.d/atlas (+ atlas-resident, an example, not installed), resident/ (resident.env, start-resident.sh), systemd/atlas-resident.service
docs/                          quickstart (blank server to a working resident), architecture (incl. untrusted input), configuration, security, resident (connecting an AI agent, toolset, restarts), compatibility (Claude Code formats the taint gate reads)
.github/workflows/tests.yml    CI: tests, shell syntax and an installer dry run on every push
```

---

## The system at a glance

```mermaid
flowchart LR
    subgraph SRC["What is watched"]
        direction TB
        OS["Machine identity<br/>services, ports, accounts, SSH keys,<br/>sudoers, vhosts, crontabs, certs,<br/>setuid files, firewall, packages"]
        JOBS["Scheduled jobs<br/>(your contracts in jobs.d)"]
        JRN["systemd journal<br/>SSH logins, sudo, failed units, OOM"]
        WEB["Apache: requests for<br/>sensitive paths (.env, .git, wp-config)"]
        HTTP["Public sites<br/>expected HTTP codes"]
    end

    subgraph PERIODIC["Every 30 min (cron)"]
        PATROL["patrol.sh<br/>runs all periodic sensors"]
    end

    subgraph REALTIME["Always on (systemd daemon)"]
        STREAM["stream.py<br/>follows journal and Apache log"]
        ROUTER["router.py<br/>who must hear it?"]
    end

    subgraph STATE["State directory"]
        ALERT[("ALERT<br/>current alarm")]
        BUS[("events.jsonl<br/>event bus")]
        BASE[("baseline.json<br/>accepted state")]
        HB[("heartbeat.log and<br/>stream.heartbeat")]
    end

    subgraph WHO["Who reacts"]
        RES["AI resident<br/>(optional agent session)"]
        HUMAN["Human<br/>(mail or notify command)"]
    end

    OS --> PATROL
    JOBS --> PATROL
    HTTP --> PATROL
    BASE -.->|"compared with"| PATROL
    PATROL --> ALERT
    PATROL --> BUS
    PATROL --> HB

    JRN --> STREAM
    WEB --> STREAM
    STREAM --> BUS
    STREAM --> ROUTER
    STREAM --> HB
    ROUTER -->|"critical and<br/>resident absent"| HUMAN

    BUS --> SENSOR["session-sensor.sh<br/>(--once in the background; Monitor is the fallback)"]
    ALERT --> SENSOR
    SENSOR -->|"wakes in seconds"| RES
    RES -->|"bless, fix, ack"| BASE

    ESC["escalation.sh<br/>every 10 min, no LLM"]
    ALERT --> ESC
    HB --> ESC
    ESC -->|"silence or<br/>unanswered alarm"| HUMAN
```

Three independent paths reach a person, and each one covers the failure of another:

| Path | Latency | Needs the AI? | Covers |
|---|---|---|---|
| Stream → bus → session sensor → resident | seconds | yes | SSH login from an unknown IP, sudo by a stranger, a failed unit, OOM, a leak of a sensitive file |
| Patrol → ALERT → session sensor → resident | ≤ 30 min | yes | any drift of the machine's identity, broken jobs, disk/RAM/certs, sites returning the wrong code |
| Router → notify/mail, Escalation → mail | ≤ 2 min / ≤ 10 min | **no** | the resident is dead or absent (or there is none), an alarm nobody acknowledged, the patrol or the stream went silent |

---

## Modules

```mermaid
flowchart TB
    subgraph A["atlas/ (periodic layer)"]
        direction LR
        ATLASPY["atlas.py<br/>snap, check, bless, ack, show<br/>thresholds, silent"]
        PATROLSH["patrol.sh<br/>one patrol run"]
        JOBSSH["jobs.sh<br/>runner for jobs.d contracts"]
        SENSORS["sensors/<br/>ssh_logins.py, http_probes.py"]
        LIB["lib.sh, envfile.py, i18n.py<br/>config file and messages"]
    end
    subgraph S["sentinel/ (real-time and escalation layer)"]
        direction LR
        BUSPY["bus.py<br/>emit, follow (JSONL bus)"]
        STREAMPY["stream.py<br/>journal and web followers"]
        ROUTERPY["router.py<br/>human when resident absent"]
        ESCSH["escalation.sh<br/>LLM-free path to the human"]
        SENSORSH["session-sensor.sh<br/>wakes the AI session"]
        UNITS["units/, apache/<br/>templates"]
    end
    subgraph ST["state directory (yours)"]
        direction LR
        JD["jobs.d/*.sh"]
        BD["bridges.d/*"]
        CFG["sentinel.env, http-expected.json,<br/>known-ips.txt, pauses/"]
    end
    PATROLSH --> ATLASPY
    PATROLSH --> JOBSSH
    PATROLSH --> SENSORS
    PATROLSH --> BD
    PATROLSH --> BUSPY
    JOBSSH --> JD
    STREAMPY --> BUSPY
    STREAMPY --> ROUTERPY
    SENSORSH --> BUSPY
    LIB -.-> CFG
```

| Module | Runs as | What it does |
|---|---|---|
| `atlas/atlas.py` | CLI, called by the patrol | Takes a JSON snapshot of the machine's identity (`snap`), diffs it against `baseline.json` (`check`), promotes a reviewed snapshot to the baseline (`bless`), records an acknowledgement of the current ALERT content with the user's name (`ack`), deletes a delivered `REPORT-TO-SEND` and logs who did it (`delivered`), prints what it sees (`show`). Also judges thresholds and "silent failures" (timer services that end in error). Volatile numbers live under `vitals` and are never diffed. A failed measurement is UNKNOWN, never an empty inventory; a tool that is not installed is simply absent. |
| `atlas/reports.py` | Called by the patrol (`publish`) and imported by `atlas.py` | Publishes the report without losing one that waits: the old report is first kept as `REPORT-TO-SEND.undelivered.<sha256>` (newest 20 kept), the new one is linked into the empty slot, leftovers of crashed runs are recovered. Stdlib only. |
| `atlas/patrol.sh` | cron, minutes 7 and 37 | Runs every periodic sensor under a time limit, runs the report bridges, writes `drift.log` and `heartbeat.log`, raises or clears `ALERT`, emits one bus event per new or changed ALERT section. Never touches the baseline. |
| `atlas/jobs.sh` | sensor | Generic runner: provides `check`, `check_last_line`, `check_last_match`, `paused`, `problem`, `unknown` and sources every `jobs.d/*.sh`. |
| `atlas/sensors/ssh_logins.py` | sensor | SSH logins in the last 24 h (journal units `ssh` and `sshd`) from IPs outside `known-ips.txt`. |
| `atlas/sensors/http_probes.py` | sensor | Every enabled vhost answers with its expected first status code; optional extra URLs answer 200. |
| `sentinel/bus.py` | library + CLI | Append-only JSONL bus with `flock`, rotation at 5 MB (3 generations), validation, and `follow` with tail -F semantics and per-fingerprint dedup. `replay` re-reads the bus gap through the same filter, `wake-dir` prints where the wake state lives; `follow --max-per-hour` is the shared wake budget. |
| `sentinel/stream.py` | `sentinel-stream.service` (Type=notify, watchdog 120 s, MemoryMax 80 M) | Follows the journal (`ssh.service` and `sshd.service`, `sudo`, PID 1, kernel) and the Apache sensitive-path log; turns lines into events; touches a heartbeat every 60 s. |
| `sentinel/untrusted.py` | library (stream, sensors) | `clean()` / `quote()`: untrusted text as printable, bounded ASCII data; `suspicious()`: a documented heuristic that adds an `input.injection-suspect` warning. A signal, not a defense. |
| `sentinel/router.py` | inside the daemon | For a `critical` event: if the resident is absent (or none is configured), notifies the human at once, at most once per fingerprint per 6 h. |
| `sentinel/notify.py` | CLI + library | Sends a notice to the human, or queues it in `runtime/outbox/` when delivery fails; the next escalation run delivers it (`notify.py drain`). |
| `sentinel/mailfmt.py` | library | Builds the multipart text + HTML alert mail and sends it with `sendmail -t -oi -odi`, falling back to plain `mail -s`. |
| `sentinel/digest.py` | called by escalation | Daily digest of the agent's `sudo` actions, delivered through the notifier outbox. |
| `sentinel/bus_alerts.py` | called by escalation | Collects the `alert` and `critical` bus events of the last 6 h that nobody handled and mails them as one `bus-alert` notice (at most 20 lines, one notice per 30 min). |
| `sentinel/escalation.sh` | `sentinel-escalation.timer`, every 10 min | Mails the human (and calls the notify command) when the patrol is silent > 45 min, the resident is dead, an alarm is unacknowledged > 45 min, or the stream heartbeat is older than 5 min. Same kind at most once per 6 h. Also sends the `bus-alert` notice, delivers the notifier outbox (`notify.py drain`), sends the daily digest at or after `SENTINEL_DIGEST_HOUR`, and fetches `SENTINEL_HEARTBEAT_URL` after a clean run. |
| `sentinel/session-sensor.sh` | the agent session: `--once --reset` as a background command that wakes the agent when it exits (fallback: the monitor tool, re-armed on expiry) | Prints the first burst (ALERT appeared, a bus event `alert`+, an escalation, a report to deliver) and exits; as a monitor, one line per change. Silence costs nothing. |

---

## What happens, step by step

### A stranger logs in over SSH (real-time path)

```mermaid
sequenceDiagram
    autonumber
    participant J as systemd journal
    participant S as stream.py
    participant B as events.jsonl
    participant R as router.py
    participant M as session-sensor.sh
    participant AI as AI resident
    participant H as Human

    J->>S: "Accepted publickey for ops from 203.0.113.7"
    S->>S: IP not in known-ips.txt, severity critical
    S->>B: emit event (fingerprint auth.ssh.accepted-login:ops@IP)
    S->>R: route(event)
    alt resident present
        R-->>R: nothing to do, the resident will see it
        B-->>M: bus.py follow prints the line
        M-->>AI: background command exits, wakes the agent within seconds
        AI->>AI: investigate (who, from where, what next)
        AI->>H: verdict, not a raw alarm
    else resident absent, not configured, or RESIDENT-OFF
        R->>H: notify command or mail at once (one per 6 h per fingerprint)
    end
```

### A sensitive path is requested (real-time path)

`sentinel/apache/sentinel-sensitive.conf` logs requests for `.env`, `.git`, `wp-config`, dumps and similar to a separate log, which `stream.py` follows. A hit that was answered 2xx is a leak candidate: an empty 2xx (0 body bytes, a placeholder page) is `warning` with no `fallback` evidence; a 2xx with a body is `critical` unless one of two rules says it is probably a catch-all page (D-AM-5):

- A `2xx` answer with `Content-Type: text/html` on a path that is not HTML by nature (so not `phpinfo`, `server-status`, a directory listing or `/.git/`) is usually a single-page application or a catch-all page answering everything: severity `warning`, with `fallback` evidence, not `critical`.
- A body size already seen for **two or more distinct sensitive paths on the same vhost within 24 hours** is the same page again: `warning` with `fallback` evidence as well. This memory is in-process, so a restart of the stream clears it.

The first rule needs the Content-Type in the log: the snippet logs `"%{Content-Type}o"` between the client address and the status. **Operators redeploy the snippet** (copy `sentinel/apache/sentinel-sensitive.conf` to `/etc/apache2/conf-available/`, `sudo a2enconf sentinel-sensitive`, `sudo apache2ctl configtest`, `sudo systemctl reload apache2`). The old log format keeps working with the size rule only. See [docs/configuration.md](docs/configuration.md) (`SENTINEL_WEB_LOG`).

### The machine drifts (periodic path)

```mermaid
sequenceDiagram
    autonumber
    participant C as cron (7 and 37)
    participant P as patrol.sh
    participant A as atlas.py
    participant ST as state directory
    participant M as session-sensor.sh
    participant AI as AI resident
    participant E as escalation.sh
    participant H as Human

    C->>P: start
    P->>A: check (snapshot vs baseline.json)
    A-->>P: "~ CHANGED crontabs.ops.sha ..." (exit 1)
    P->>ST: write ALERT and ALERT.since, drift.log, heartbeat "alarm"
    P->>ST: emit one bus event per ALERT section
    ST-->>M: ALERT appeared
    M-->>AI: wake up
    alt the owner or the resident made the change
        AI->>A: bless (baseline becomes current)
        AI->>ST: atlas.py ack
        Note over P,ST: next patrol is clean, ALERT removed
    else nobody can explain it
        AI->>H: intrusion report
    end
    E->>ST: ALERT older than 45 min and not acknowledged?
    E->>H: "alert without a recipient" mail (one per 6 h)
```

How a sensor reports to the patrol: exit 0 clean, exit 1 findings on stdout, exit 2 could not measure (reasons on stderr; findings may still be on stdout and are kept next to the reasons), and **exit 1 with an empty stdout is UNKNOWN**, not a finding without text. An uncaught exception in a sensor is exit 2 as well. `atlas.py check` with a failed collector prints the UNKNOWN block **and** the diff of the sections that did measure (exit 2, `bless` is still refused until nothing is unknown). The bus event for an UNKNOWN section carries `reasons` and `findings` (bounded lists) and `findings_more` (how many were cut). A timer-started service whose last run ended in `Failed with result`, `Succeeded`, `Finished` or `Deactivated successfully` is judged by that line (`atlas.py silent`); a job contract's last log line is cleaned (printable, 120 characters) and a `{placeholder}` inside such a value is never expanded.

**What the snapshot covers.** Besides packages, users, listening ports, services, units, SSH keys and crontabs, the snapshot holds the `groups` section
(every group with a member, including a user's primary group, and every group with gid 0) and the `persist_files` section: the names, modes, owners and
hashes (never contents) of the files in `/etc/ssh/sshd_config.d`, `/etc/profile.d`, `/etc/cron.hourly`, `/etc/cron.daily`, `/etc/cron.weekly` and `/etc/cron.monthly`, plus
`/etc/crontab`. A systemd unit's `.d/*.conf` drop-ins are hashed with the unit, and a symlinked unit or drop-in directory is recorded as a link with its owner.
Keys in `~/.ssh/authorized_keys2` are merged into the account's fingerprints with the suffix ` [authorized_keys2]`. A path Atlas cannot measure makes that path UNKNOWN
(a `section:path` error key), not the whole section: the rest of the diff is still shown, and `bless` stays refused until it is measured.

### Nobody is home (LLM-free escalation)

```mermaid
flowchart LR
    T["sentinel-escalation.timer<br/>every 10 min"] --> E["escalation.sh"]
    E --> Q1{"patrol heartbeat<br/>older than 45 min?"}
    E --> Q2{"resident configured<br/>and not alive?"}
    E --> Q3{"ALERT older than<br/>45 min, not acked?"}
    E --> Q4{"stream heartbeat<br/>older than 5 min?"}
    E --> Q5{"resident unit active but<br/>no session sensor for 60 min?"}
    E --> Q6{"alert-level bus event<br/>nobody handled?"}
    Q1 -->|"yes"| MAIL["mail and notify command<br/>(per kind, one per 6 h)"]
    Q2 -->|"yes, and no RESIDENT-OFF"| MAIL
    Q3 -->|"yes"| MAIL
    Q4 -->|"yes, and not paused"| MAIL
    Q5 -->|"yes"| MAIL
    Q6 -->|"yes"| MAIL
    Q1 -->|"no"| OK["heartbeat ok"]
    Q2 -->|"no"| OK
    Q3 -->|"no"| OK
    Q4 -->|"no"| OK
    Q5 -->|"no"| OK
    Q6 -->|"no"| OK
```

Six kinds of problem exist, each mailed at most once per 6 h: `patrol-missing` (no patrol heartbeat at all), `patrol-silent`
(heartbeat older than 45 min), `stream-silent` (stream heartbeat missing or older than 5 min), `resident-dead` (configured but
not alive, and no `RESIDENT-OFF`), `resident-unresponsive` (the unit is active but no `session-sensor.sh` runs in it for
`SENTINEL_RESIDENT_SENSOR_MAX_AGE` minutes: an expired login, an exhausted limit, a hung harness; then the router treats the
resident as absent) and `alert-unacked` (ALERT older than 45 min, not acknowledged).

**Alert-level bus events reach the human too.** The router mails only `critical` events; an `alert` event (a sudo command, a failed unit,
an OOM kill, an unreadable log source) used to reach a live session only. Each run now also looks at the `alert` and `critical` events of the last 6 h
(not the patrol's own, `atlas.patrol`: ALERT and `alert-unacked` cover it) and mails the ones nobody handled as one `bus-alert` notice:

- **Resident dead, switched off, unresponsive or not configured:** at once, on the next run. A host without a resident gets these notices too.
- **Resident present:** an event is mailed when it is older than `SENTINEL_BUS_ALERT_MAX_AGE` minutes (default 45; `0` = never while a resident responds) and not handled. Handled means the resident re-armed its session sensor after the event (the sensor process started later) or ran `atlas.py ack` or `atlas.py bless` at or after it.
- **Limits:** at most one notice per 30 minutes, 20 lines each (the rest is counted and comes in a later notice), one mention per event fingerprint per 6 h. Delivery is at-least-once: if an escalation run is killed or times out right after sending, the next run (about 10 minutes later) sends the events that are still due then again, so you can get the same `bus-alert` mail twice, but never a silently dropped notice. Event text in the mail is cleaned and bounded, and the subject carries only the count.

The unit exits with **1 when it reported a problem** (the human was told: for systemd that is success, `SuccessExitStatus=1`, so the
unit does not sit in `failed` after every working alarm), with **2 when it could not do its job** (no recipient configured, or an
unsafe state directory) and every signal (a kill, a time-out) counts as a failure.

---

## Life of an alarm

```mermaid
stateDiagram-v2
    [*] --> Clean
    Clean --> Raised: patrol finds drift or a failing sensor
    Raised --> Raised: body changes (ALERT rewritten, ALERT.since kept)
    Raised --> Acknowledged: resident or human runs atlas.py ack
    Raised --> Escalated: 45 min without ack, mail and notify
    Acknowledged --> Raised: body changes after the ack
    Acknowledged --> Clean: fixed or blessed, next patrol is clean
    Escalated --> Acknowledged: resident or human acks
    Escalated --> Clean: cause removed, next patrol is clean
    Clean --> [*]
```

A sensor that cannot judge (time limit, missing permission, unreadable file) is reported as **UNKNOWN**, never as
clean: silence mistaken for health is the failure mode this whole design exists to prevent.

An ALERT body carries only **stable facts** (the condition and its threshold, for example "disk /: at least 90% used"), never a live value: text that changed on every patrol would count as new content and defeat the acknowledgement. The current numbers are in `atlas.py show`. After the upgrade to 0.4.0 the wording of some bodies changed, so expect **one** re-alert per standing alarm.

---

## Timing

```mermaid
gantt
    title One hour of Atlas (minutes after the full hour)
    dateFormat mm
    axisFormat %M
    section cron
    patrol run           :p1, 07, 2m
    patrol run           :p2, 37, 2m
    section systemd timer
    escalation           :e1, 00, 1m
    escalation           :e2, 10, 1m
    escalation           :e3, 20, 1m
    escalation           :e4, 30, 1m
    escalation           :e5, 40, 1m
    escalation           :e6, 50, 1m
    section daemon
    stream heartbeat every 60 s :active, s1, 00, 60m
```

| What | When | Budget |
|---|---|---|
| `patrol.sh` | cron `7,37 * * * *` | each sensor has its own time limit (atlas check 100 s, HTTP probes 90 s ...); a full run takes about 30 s |
| `escalation.sh` | `OnCalendar=*-*-* *:00/10:00 UTC` (UTC, so the autumn DST change cannot skip an hour) | 300 s (`TimeoutStartSec`; the run budget is 240 s), 128 MB |
| `stream.py` | always; heartbeat 60 s, systemd watchdog 120 s | 80 MB, 10 % CPU |
| snapshot retention | cron `40 4 * * *` | snapshots older than 30 days are deleted |

---

## Code and state are separate

```mermaid
flowchart LR
    subgraph CODE["/opt/atlas (this repository)"]
        C1["atlas/ sentinel/ i18n/ examples/ docs/ agent/ AGENTS.md VERSION CHANGELOG.md"]
    end
    subgraph STATEDIR["/var/lib/atlas (never in git)"]
        S0["sentinel.env (the one config file)"]
        S1["baseline.json, current.json, snapshots/"]
        S2["known-ips.txt, http-expected.json, pauses/"]
        S3["jobs.d/, bridges.d/ (your plugins)"]
        S4["ALERT, ALERT.since, ALERT.acked, REPORT-TO-SEND"]
        S5["drift.log, heartbeat.log, events.jsonl, runtime/ (stream heartbeat, notice outbox)"]
    end
    ENV["SENTINEL_ATLAS=/var/lib/atlas"] --> CODE
    CODE -->|"reads config, writes state only here"| STATEDIR
```

The code directory holds **no instance data**: the installer stages it from `git archive HEAD` (tracked files only, never ignored state), makes it root-owned, and a test guards that no test run writes `events.jsonl`, `events.lock` or `runtime/` next to the code.

One variable, `SENTINEL_ATLAS`, selects the state directory for every script; code locates itself by its own
path. Unset, state lives next to the code in `atlas/` (that is how the tests run). The units read `sentinel.env`
through `EnvironmentFile=` without the `-` prefix: a missing file fails the unit loudly instead of silently running
unconfigured.

---

## Principles

1. **No LLM on the alarm path.** Detection and escalation are stdlib Python and bash. The AI is a reader and a fixer, never a link in the chain that calls the human.
2. **Silence is not health.** Every layer writes a heartbeat; another layer watches it. A sensor that cannot measure says UNKNOWN.
3. **The baseline changes only by a deliberate `bless`,** after the change is understood.
4. **Events wake the AI; it never polls.** A polling loop inside an AI session once cost about 100 M tokens in a day; the session sensor costs nothing while nothing happens. The wake is one turn per event and zero on a quiet day, because the `--once` command simply runs until something happens. A Monitor re-armed every 30 minutes is not "no polling": each expiry is a full-context turn with nothing to report, which is why it is only the fallback.
5. **One alarm, one recipient, no spam.** Dedup per fingerprint (1 h for the resident, 6 h for the human); mail at most once per 6 h per kind.
6. **Testable alarm branches.** Every path that would mail a human runs in a test with stubs; a branch nobody ever ran is a hope, not a safeguard.

More: [docs/architecture.md](docs/architecture.md) (layers, event format, engineering rules),
[docs/configuration.md](docs/configuration.md), [docs/security.md](docs/security.md) (what Atlas can read),
[docs/resident.md](docs/resident.md) (connecting an AI agent), [docs/quickstart.md](docs/quickstart.md) (blank server to a working resident),
[docs/compatibility.md](docs/compatibility.md) (Claude Code formats the taint gate reads).

## Tests

```bash
python3 -m pytest -q          # needs python3-pytest; about 1,300 tests, a few minutes on one vCPU
```

Every test runs on temporary directories with stubbed commands: no root, no mail, no network, no real state (a session-wide guard in `atlas/tests/conftest.py` fails the run if a test leaves state files in the code directory). The test run strips every inherited `SENTINEL_*`, `ATLAS_*` and `RESIDENT_*` variable (`tests/conftest.py`, `tests/test_env_isolation.py`), so it cannot touch a live install.
GitHub Actions runs the same suite on every push and pull request (Python 3.11 and 3.13), plus the commit-subject check, `bash -n` and shellcheck on every
shell script, ruff, an installer dry run, and, on tags, verification of the signature against `.github/allowed_signers`: [.github/workflows/tests.yml](.github/workflows/tests.yml).

## Contributing

- Commit subjects follow Conventional Commits: `type(scope): summary` with `feat`, `fix`, `docs`, `style`, `test`, `refactor`,
  `perf`, `build`, `ci`, `chore` or `revert`. CI checks every non-merge commit
  (`bash .github/check-commits.sh <base> HEAD` does the same locally). After a force-push the old base commit is gone from
  the clone: the check then falls back to the commits since the merge base with `origin/main` (or to the head commit
  alone when `origin/main` is missing) and says so.
- Write the test first and watch it fail for the stated reason. Product code is standard library only; `ruff`,
  `shellcheck` and `pytest-cov` are development tools.
- Before you push: `python3 -m pytest -q`, `ruff check --config .github/ruff.toml .`, and
  `shellcheck $(git ls-files '*.sh')`.
- Releases are signed tags; a change to `.github/allowed_signers` is a change of who may publish.
