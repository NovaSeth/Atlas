# Security model

Atlas reads a lot and writes almost nothing. It runs as an unprivileged user (installer default `atlas`) with a
sudoers drop-in that allows the fixed command lines below, as root, without a password - and no others. The commands
are read-only in effect, but not all of them are content-blind: `cat` of Apache vhost files and `journalctl` return
text, while `sha256sum`, `ls`, `test` and `ssh-keygen -lf` return hashes, names or fingerprints only. Anyone who
controls the Atlas account can run each allowed line with any argument its rule accepts (see *Threat model*).

## What Atlas writes

- Its **state directory** (`SENTINEL_ATLAS`): `baseline.json`, `ALERT*`, `events.jsonl`, logs, and `runtime/`
  (escalation markers, stream heartbeat, router and digest state; owner and mode are checked at use). Installs from before this layout kept
  it in `/var/tmp/sentinel`; the installer moves it into `runtime/` on upgrade. `runtime/outbox/` holds notices
  that could not be delivered at once, one file each, until the next escalation run delivers them
  (`notify.py drain`). `runtime/bus-alerts.json` (with `bus-alerts.lock`) remembers which alert-level bus events the escalation already mailed: it is keyed by a digest of the event fingerprint, never by event text, is read strictly (a hostile or unreadable file means a fresh state, never a crash) and is written as a temp file plus rename with mode 0640. Atlas never writes into the code directory, `/etc`, or anything it watches; the code directory holds no instance data (the installer stages it from `git archive HEAD`, tracked files only, and a test guards that a test run leaves no state next to the code).
- It sends mail (`mail`) and runs `SENTINEL_NOTIFY_CMD` if you configure one. The `bus-alert` notice quotes bus text that came from logs: every line is cleaned (printable characters only, 200 at most), the subject carries only a count, and the footer says the text is data, not instructions. A host without a resident gets these notices too (see *Nobody is home* in the README).
- **Opt-in heartbeat URL.** When `SENTINEL_HEARTBEAT_URL` is set (empty by default), every clean escalation run makes
  one HTTP GET to that URL (10 s socket timeout, a redirect counts as failure, the URL is never logged). It carries
  no payload, but the receiver learns the host's public IP address and that the escalation timer is alive.
- Apart from that there is no telemetry and no network call except the HTTP probes to your own vhosts. What an AI
  agent you attach sends to its provider is described in *Threat model*; Atlas itself never contacts a provider.
- The **installer** is the exception: run as root, it creates the user, the state directory, the systemd units,
  the optional Apache snippet, the sudoers drop-in and (on request) the crontab lines. `uninstall.sh` removes them.
  It installs the code **root-owned from `git archive HEAD`** (never ignored files; uncommitted changes are not installed and a warning names them). The checkout may belong to the agent account, so every git call runs with hooks, fsmonitor and global config off, and as root git runs as the checkout's owner, never as root (a checkout owned by another user needs `runuser` or `setpriv`). State subdirectories and state files are written as the Atlas user; a symlinked or foreign-owned subdirectory is skipped with a warning. `--state` refuses system roots and a non-empty foreign directory without `sentinel.env`; `uninstall.sh --purge` refuses a directory without `sentinel.env`. An in-place install that is not owned by root prints a warning.
- **The revive is the one root unit besides the installer** (0.5.3, D-AM-55..66). `atlas-resident-revive.service` restarts the resident unit when its session sensor stays absent; it exists so that the `atlas` account stays read-only (the sudoers drop-in is unchanged: no restart right was added). It has no `User=` and no `EnvironmentFile=`, runs with `CapabilityBoundingSet=CAP_DAC_READ_SEARCH`, `ProtectSystem=strict`, no network and a system call filter, and is pinned by a test. *Reads:* `sentinel.env` (atlas-writable, so only data: opened `O_NOFOLLOW|O_NONBLOCK`, a regular file of at most 64 KiB or it counts as absent, parsed for four allowlisted keys, never loaded into the environment), `RESIDENT-OFF` and `pauses/resident-revive` (existence only), `/proc` and the cgroup file system (the measurement). *Writes:* only `/var/lib/atlas-revive` (`absent-since`, `backoff`, `last`, `status`, `lock`; temp file, `O_EXCL`, rename), never a file in the atlas state directory. *Its one command:* `systemctl try-restart` of the unit fixed in its own unit file; `sentinel.env` must name the same unit or nothing happens. A forged `sentinel.env` can at most switch the revive on and pick timings above hard floors: a restart needs 30 minutes of measured absence and comes at most once per 60 minutes, and the escalation's marker and flag are never read. Escalation (atlas) reads the root-owned stamp only as a regular file owned by root, not a symlink, not group/other-writable and at most 512 bytes, matched against a strict pattern; the launcher accepts the same stamp only after the same checks on the file and every ancestor directory, for the current boot id and a fresh time, and uses only the validated fields.
- **The revive never runs operator-owned code.** `revive.py` refuses to act (`unsafe-code`) when the code tree it executes is not root-owned, and `install.sh` does not install or enable the revive units for an in-place install whose tree is owned or writable by a non-root account; it removes existing revive units in that case.
- **The installer fails closed** (0.5.0, D-AM-25). Every step that changes the system goes through one wrapper; the first failure stops the run, prints `install: step <name> failed (exit <n>); changed so far: <list>` on stderr and exits 1 (2 stays for usage errors and refusals before any action). The sudoers drop-in is rendered, staged as `.atlas.new`, validated with `visudo -cf`, then renamed into place: a file that fails validation is never installed and the staged file is removed. `--with-apache` first checks for `a2disconf` and a passing `apache2ctl configtest`; if the test fails after the snippet is enabled, the installer runs `a2disconf` (the compensation is reported in the block) and never reloads Apache. The crontab is read first: only "no crontab for the user" counts as empty, any other failure stops the install before a write, and the new crontab is written from a file, so a failed read can never wipe your lines. `uninstall.sh` follows the same read rule and exits 1 when the crontab could not be handled. A template that renders empty or leaves a `@PLACEHOLDER@` stops the install before any unit is installed.


## Threat model

Atlas is a detector with a narrow privilege, so this section says whom it defends against, whom it cannot, and
what leaves the host.

**In scope**

- *Internet clients.* Anyone who can send a request, an SSH user name or a login attempt controls text that reaches
  the bus (request paths, user names). Defense: the text is cleaned and bounded, the stream requires journald's
  trusted fields, and the session sensor shows attacker-controlled events by sensor name and digest only (see
  *Untrusted input* in [architecture.md](architecture.md#untrusted-input)).
- *Local unprivileged users.* They can write to the journal and run `sudo` with a command line of their choosing.
  A `sudo` log line counts only when the journal entry's sender matches: `_EXE` must be a configured sudo path
  (`SENTINEL_SUDO_EXE`, default `/usr/bin/sudo`) and `_UID` must map to the user named in the message. Only when the
  entry has no `_EXE` does the check fall back to `_COMM` equal to `sudo`, which is weaker (a process can name
  itself `sudo`). A mismatch becomes an `auth.sudo.forged` warning instead of a `sudo` event.
- *The operator-side session sensor.* It runs as the operator, but `sentinel.env` belongs to the Atlas account. It therefore loads only an allowlist of value settings from it (`SENTINEL_LANG`, `_WAKE_MAX_PER_HOUR`, `_INTERVAL`, `_ONCE_SETTLE`, `_FOLLOW_RETRY`): the file cannot name a program, a state directory or a file to write. `SENTINEL_BUS_CMD` and every other path or command setting is taken from the sensor's own environment only (D-AM-8).
- *A manipulated or compromised agent.* Text from logs can try to steer an attached AI agent. The alerting path
  contains no model, so the human is told regardless. The agent reads raw logs only through a quarantined reader and
  needs a human message before a privileged action once it has read untrusted text (see
  [resident.md](resident.md); the taint gate recognises programs by name and treats every word of a command as a candidate program, with exemptions only for data-only options of programs that read names); its wake-ups are capped (`SENTINEL_WAKE_MAX_PER_HOUR`, default 12); its own `sudo`
  use (`SENTINEL_AGENT_SUDO_USERS`) is summarised in a daily digest.
- *Forged log lines.* Covered by the two points above: the trusted journald fields decide, never the message text.
- *The boot-time agent service.* The optional `atlas-resident` unit starts an AI with shell access at every boot, with
  nobody watching: a standing privilege, limited only by the rights of the agent account and by the approval mode
  in `resident.env` (`bypassPermissions` removes the human approval step). Its logins are files in that account's
  home (see [resident.md](resident.md#logins-and-restarts)); an expired login stops the start and escalates.

**Out of scope, with reasons**

- *An intruder with root.* Root can stop the daemons, rewrite the baseline and the state directory and forge any
  journal field. Atlas on the same host cannot detect what root hides.
- *Takeover of the MTA or the notification channel.* Escalation is one mail or one `SENTINEL_NOTIFY_CMD`. Whoever
  controls that channel controls whether the human hears anything. Use a channel you monitor independently.
- *The machine itself dying.* A dead host reports nothing (host failure); see [When a layer dies](architecture.md#when-a-layer-dies) for what
  is detected from inside and what needs a check from outside.
- *An attacker with the Atlas account.* That account can edit `sentinel.env` (recipient, notify command), the
  baseline and the pauses, and can run every allowed `sudo` line with any argument its rule accepts. Treat it as a
  service account with a sensitive read role and never give an agent a shell as this account.
- *Authenticity of stored events.* Entries on the bus and files in the state directory are not signed; integrity
  rests on file permissions. HMAC is not implemented.

**What an attached agent sends to its model provider**

Atlas itself sends nothing to a provider. An AI agent attached to it does, as the content of its context: IP
addresses (SSH logins, web clients), user names (SSH, sudo), host configuration read from `ALERT`, `events.jsonl`
and `atlas.py show` (vhost names, listening ports, unit, cron and certificate names), and command lines (sudo
commands, process names). The session sensor shows attacker-controlled bus text as a sensor name and digest, but an
agent that reads `events.jsonl` or `ALERT` directly sees the cleaned text.

IP addresses and login names are personal data under the GDPR. Before you attach an agent you need a legal basis
(for example a documented legitimate interest in securing the system), a data processing agreement with the model
provider, and an assessment of where the provider processes the data. Atlas does not replace addresses or names
with tokens: pseudonymisation is not implemented. Without an agent nothing leaves the host except the notices you
configured and the opt-in heartbeat GET.

## The taint gate (0.5.0)

The optional gate in `agent/claude-code/hooks/` (README, *Taint gate*) closed these gaps in 0.5.0 (D-AM-22, D-AM-29):

- **Sources.** Mail spools (`/var/mail`, `/var/spool/mail`, `~/Maildir`), mail readers, container logs (`docker`, `podman`, `nerdctl`, `kubectl`, `crictl`, `ctr` `logs`/`attach`, the compose forms, `docker cp` out of a container) taint the session like `/var/log`.
- **One reader.** While tainted, only the subagent `atlas-resident:log-reader` may be launched. A copy under a bare name (`log-reader`) is denied: its name proves nothing. `TaskStop` is denied (stopping a task is an action); `dpkg-query -W` (read-only options) is allowed.
- **Inherited taint.** A subagent first seen while its parent is tainted starts tainted; the reader is exempt. The seen-map is capped (200 entries, first in first out) and a missing flag falls back to marking the agent.
- **Background commands.** A background Bash task is tracked by its task id and its output file; reading the output (`TaskOutput`, `BashOutput`, the file, the task notification) of a task that read untrusted data taints the session. When the harness gives no task id, the next untrusted background launch is refused.
- **Fail closed registries.** A copy registry (`artifacts.json`, the latent one) that cannot be read, or holds an entry that is not an absolute path string or a `full` that is not a boolean, taints every read and every command that is not on the read-only allowlist (`registry-unreadable` in `gate.log`) and is never rewritten. `taint-registry remove` opens the lock file and the registry with `O_NOFOLLOW`, requires a regular file owned by the state directory's owner, writes a temp file with `O_EXCL`, keeps the owner and mode, and exits 1 when `.lock` is missing. A registry that an older `remove` left root-owned is fixed with `chown`.
- **Parsing.** `cd` targets are followed when a relative path is judged (a set of at most 16 directories, then "unknown"); a `$CDPATH` is not; a backslash-newline joins lines; `env -C`, `sudo -D` and `--chdir` count as a `cd`; a relative word whose directory is unknown is judged as unresolved. Directory options of nested wrappers (`env -C /a sudo -D b`) are resolved in order and move the destination of a recorded copy (a redirection is opened in the shell's directory); a copy out of a container (`docker cp c:/path dest`, also `podman`, `nerdctl`) registers its host destination, and a form whose destination cannot be parsed, a tar stream into a pipe, a wrapper option the gate does not know before a copy, or a root or namespace changer (`chroot`, `nsenter`, `flock`, ...) before one is denied as `copy-unresolved`. An `env -S` string and a command or process substitution are classified like a `sh -c` string.
- **Unresolved destinations (0.5.2, D-AM-47).** After an untrusted read, a write destination the gate cannot state with certainty is denied as `copy-unresolved`; one it can state is recorded as before, and a quoted or escaped name is a literal file name. It reads every redirect that opens a file, `ln`, `tar`, `zip`, `find` (`-fprint`, `-exec`) and the command strings of `sudo -s`, `sudo -i` and `flock -c`, and it skips the shell keywords before a command (`if`, `then`, `do`, `!`, `{`). It denies a destination that expands (`$X`, a glob, a brace, `~user`), a program word that expands before two or more operands (a variable program word with fewer than two operands is not judged), a `tar` long option it does not know by its full name, a relative destination under a login shell, and a nested command line under `chroot`, `nsenter`, `unshare` or `sudo -R`. Backticks run in double quotes or bare, and are text in single quotes, in comments and in a here-document with a quoted delimiter. The gate does not track `cpio`, `pax`, `7z`, `split`, `sed w`, `unzip` and `gzip FILE` as writers: the classifier is best effort for unknown writers.
- **Emergency switch.** In production only `/etc/claude-taint-gate.off` (root-owned regular file) turns the gate off. The `TAINT_SWITCH` override of that path is honoured only when `TAINT_GATE_TEST=1` is set, so a variable in the agent's environment cannot switch the gate off.

Known residual gaps: the output of a foreground `docker compose up` or `docker run`, `CDPATH`, and the other `TAINT_*` path overrides.

## What Atlas reads, and why

Through `sudo` (all listed in `examples/sudoers.d/atlas`):

| Command | Purpose |
|---|---|
| `ss -tulnpH` | listening sockets and their processes |
| `sha256sum` on `/etc/sudoers`, `/etc/sudoers.d/<file>`, `/etc/apache2/conf-enabled/<file>`, unit files under `/etc/systemd/{system,user}` and `/usr/local/lib/systemd/system`, and `ld.so.preload`, `hosts`, `resolv.conf`, `nsswitch.conf`, `pam.d/sshd`, `ssh/sshd_config`, `profile`, `bash.bashrc`, `rc.local`, `environment` in `/etc` | hashes of files attackers use to persist or hide (hashes only, never contents) |
| `cat /etc/apache2/{sites,conf}-enabled/<file>` | vhost names, document roots, proxies, aliases; counting SSL vhosts |
| `sha256sum` on the files in `/etc/ssh/sshd_config.d`, `/etc/profile.d`, `/etc/cron.hourly`, `/etc/cron.daily`, `/etc/cron.weekly`, `/etc/cron.monthly` and on `/etc/crontab` (one line, shown below) | hashes of persistence files; used **only as a fallback** after a permission error, when Atlas cannot read the file itself |
| `ls /etc/sudoers.d`, `ls /var/spool/cron/crontabs`, `ls -1` of `cron.hourly`, `cron.daily`, `profile.d`, `sudoers.d`, `ssh/sshd_config.d`, `apt/apt.conf.d` | a file appearing out of nowhere is a signal |
| `test -d / -e / -s` on the same places and on `~/.ssh/authorized_keys` and `~/.ssh/authorized_keys2` of accounts with a shell | existence, without reading |
| `ssh-keygen -lf` on `authorized_keys`, `authorized_keys2` and the SSH host keys | key **fingerprints** (never key material) |
| `find /usr /bin /sbin /opt -xdev -perm -4000 -type f` | setuid binaries |
| `find <unit dir> -maxdepth 2 -type f ( -name *.service -o ... )` | unit files that wait to be enabled |
| `crontab -u <user> -l` | every account's crontab (hash and line count only) |
| `journalctl -u <unit> --since -14d / -7d`, `journalctl -u ssh -u sshd --since -24h` | last result of timer services; SSH logins (the unit is `ssh` or `sshd`, depending on the distribution) |
| `certbot certificates`, `ufw status numbered`, `fail2ban-client status sshd`, `docker ps --format ...` | certificates, firewall rules, bans, containers (each only if installed) |

The sha256sum line for the persistence files, verbatim from `examples/sudoers.d/atlas` (the path components cannot start with a dot, so `..` cannot appear):

```
    /usr/bin/sha256sum ^/etc/(crontab|(ssh/sshd_config[.]d|profile[.]d|cron[.](hourly|daily|weekly|monthly))/[A-Za-z0-9@_+-][A-Za-z0-9@._+-]*)$
```

Without `sudo`: `systemctl` listings, `dpkg-query`, `df`, `free`, `/proc/loadavg`, `/etc/passwd`, `/etc/group`, a direct `lstat` and `O_NOFOLLOW` hash of the six directories above, `/etc/crontab` and the unit drop-ins (a path that is not a regular file is recorded, never followed), `/etc/apt/sources.list*`,
`/etc/cron.d`, and the journal / Apache logs through the `adm` and `systemd-journal` groups (the stream daemon).
The Docker socket is never used directly: membership in the `docker` group would be equivalent to root.

## Why regular expressions in the sudoers file

The resident's own rule (`examples/sudoers.d/atlas-resident`) accepts only the full `/usr/bin/python3` for `atlas.py show|check|bless|ack|delivered` (D-AM-13; `delivered` is D-AM-23: it deletes `REPORT-TO-SEND` and the archives `REPORT-TO-SEND.undelivered.<sha256>` only, each after renaming it aside and re-checking its sha256 (a report written meanwhile is never deleted), logs who did it and never mails; the alternation takes no argument): with a bare `python3`, `env` would search `PATH`, which a sudo without `secure_path` lets the agent account plant.

A `*` in a sudoers argument also matches spaces and `../`, so `cat /etc/apache2/sites-enabled/*` would let the
account read `/etc/apache2/sites-enabled/../../shadow`. The shipped rules therefore use sudo's `^...$` regular
expressions (sudo >= 1.9.10) with path components that cannot start with a dot, so `..` can never appear, and fixed
command lines everywhere else. The installer refuses to install a file that `visudo -cf` rejects.

Residual exposure, accepted on purpose: `test` can tell whether a path under a home directory exists, and
`sha256sum` can hash any unit file under the systemd directories. Neither reveals contents.

If your sudo is older than 1.9.10, either upgrade it or run Atlas as root (`--user root`), knowing that it then
runs with full privileges.

## Your additions

Commands you add yourself - `_extra_urls_cmd` in `http-expected.json`, `jobs.d/` contracts, `bridges.d/` bridges,
`SENTINEL_NOTIFY_CMD` - run as the Atlas user. If one of them needs privileges, add a narrow rule for exactly that
command in a separate sudoers file; do not widen `atlas`.

## Secrets

The repository contains none and needs none. `sentinel.env` may hold a recipient address and a notify command; keep
it `0640` (the installer does). Never commit a state directory to a public place: `baseline.json` is a detailed map
of your server.
