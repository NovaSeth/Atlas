# Changelog

All notable changes to Atlas are listed here, one section per release tag
([Keep a Changelog](https://keepachangelog.com/en/1.1.0/) style). The release number is the `VERSION` file;
`python3 atlas/atlas.py --version` prints it. The bracketed IDs name the work item behind each line.

## [0.5.3] - 2026-12-15

### Added

- [T-AM-21] Resident revive: a root oneshot `atlas-resident-revive.service` with `atlas-resident-revive.timer` (every 10 minutes at :05, UTC; the escalation runs at :00) runs the new `sentinel/revive.py`. When the resident unit is active, not switched off (`RESIDENT-OFF`), not paused (`pauses/resident-revive`) and its session sensor has been absent for `SENTINEL_RESIDENT_REVIVE_AFTER` minutes, it runs `systemctl try-restart` of the unit fixed in its own unit file (`atlas-resident.service`; `sentinel.env` must name the same unit in `SENTINEL_RESIDENT_UNIT`, otherwise nothing happens), at most once per `SENTINEL_RESIDENT_REVIVE_INTERVAL` minutes (default 360). Floors that hold whatever the file says: `AFTER` is at least 30 minutes and at least `SENTINEL_RESIDENT_SENSOR_MAX_AGE` (60 when that is unset or invalid; an explicit 0 adds no floor beyond 30), the interval is at least 60. It is off by default (`AFTER` unset or 0). It keeps its own state in `/var/lib/atlas-revive` (`status`, `last`, `backoff`, the absence clock and a lock), writes the backoff before it restarts, measures the sensor itself with the shared `sentinel/resident-sensor.sh`, and never restarts because of a file the atlas account owns. The next escalation run turns a revive into one `resident.revived` warning on the bus (listed in the daily digest) and a heartbeat line; if its seen marker cannot be written, the warning may repeat in a later run (delivery is at least once). The session that the revive starts finds `Session restarted by Atlas revive at <time>` in its `BOOT` file and its first prompt instead of a reboot message (D-AM-55, D-AM-56, D-AM-57, D-AM-58, D-AM-59, D-AM-61, D-AM-62, D-AM-63, D-AM-64, D-AM-65, D-AM-66).

### Changed

- [T-AM-21] `examples/systemd/atlas-resident.service` gets `SuccessExitStatus=1` and `RestartForceExitStatus=1`: `screen` exits 1 on SIGTERM, so a deliberate stop or restart is a success; a launcher exit 1 (network down) is still restarted (D-AM-60).
- [T-AM-21] The escalation sources the shared measurement in `sentinel/resident-sensor.sh` and checks `SENTINEL_RESIDENT_REVIVE_AFTER` and `SENTINEL_RESIDENT_REVIVE_INTERVAL`: a value that is not a number of minutes is named in a heartbeat line and switches the revive off (D-AM-57, D-AM-65).
- [T-AM-21] `install.sh` installs the revive units with the other units and enables the timer only when `sentinel.env` has `SENTINEL_RESIDENT_UNIT=atlas-resident.service`. It refuses a `--state` or `--code` that equals, contains or lies inside `/var/lib/atlas-revive`, and installs no revive units (and removes existing ones) for an in-place code tree (`--code` equal to the checkout) that a non-root account owns or can write. `uninstall.sh` removes the two units and only the revive's own files in its state directory, then the directory if it is empty (D-AM-64).

### Fixed

- [T-AM-21] A resident that was alive but blocked by a usage limit or an expired login stayed down until a human typed into it; nothing woke its session again. The revive restarts it (D-AM-54, D-AM-55).
- [T-AM-21] A deliberate stop or restart of `atlas-resident.service` raised a `systemd.unit-failed` alert because `screen` exits 1 on SIGTERM; with the new unit lines it no longer does (D-AM-60).

Known limits (D-AM-67): the ancestor directories of the code path are not checked, so keep the code under a root-owned path such as `/opt/atlas`. It is not yet verified on a live host that `systemctl try-restart` works under the hardening of the revive unit; see the smoke test in `docs/resident.md`.

### Upgrade notes

- Run from the new checkout of the tag (verify it first, see the README): re-run `sudo ./install.sh` with the same options as the existing installation (`--code`, `--state`, `--user`, and `--with-apache`, `--install-cron` or `--resident-user ...` only if you used them before). The sudoers drop-ins and the crontab entry are unchanged in this release (no sudoers change, no new sudo rule); the new files are the two revive units.
- New units: `/etc/systemd/system/atlas-resident-revive.service` and `/etc/systemd/system/atlas-resident-revive.timer`. The installer enables the timer only when `sentinel.env` already has `SENTINEL_RESIDENT_UNIT=atlas-resident.service`; otherwise it says so, and after you set that key you enable it with `sudo systemctl enable --now atlas-resident-revive.timer`. A missing or different `SENTINEL_RESIDENT_UNIT` alone never makes the installer disable a timer that is already enabled (the one case in which it disables and removes the revive units follows below).
- The revive does nothing until you set `SENTINEL_RESIDENT_REVIVE_AFTER` in `sentinel.env` (120 is recommended in `docs/resident.md`; `SENTINEL_RESIDENT_REVIVE_INTERVAL` is optional). An in-place install (`--code` equal to the checkout) of a tree that a non-root account owns or can write installs no revive units and prints a warning; install with a separate root-owned `--code` (for example `./install.sh --code /opt/atlas`) to get the revive. If revive unit files from an earlier run exist in such a case, the same run disables the revive timer and removes both unit files, so a root unit never points at an operator-owned tree.
- The resident unit file is re-rendered only when `install.sh` runs with `--resident-user NAME --permission-mode MODE` again. Otherwise add the two lines `SuccessExitStatus=1` and `RestartForceExitStatus=1` under `[Service]` with `sudo systemctl edit atlas-resident.service`; without them every stop or revive of the resident raises one `systemd.unit-failed` alert.
- The first `atlas.py check` after the upgrade shows the changed code tree (the new `sentinel/revive.py` and `sentinel/resident-sensor.sh`, changed scripts) and the two new unit files in the watched systemd directory. Review it with `atlas.py show`, then `bless` once.
- The Claude Code plugin is 0.5.3: restart the resident session (`sudo systemctl restart atlas-resident.service`) to load the new plugin skill text.
- The taint gate is unchanged: `copy-unresolved` denials behave as in 0.5.2.
- Once on a new host, run the smoke test in `docs/resident.md` (`sudo systemctl start atlas-resident-revive.service`, then read `/var/lib/atlas-revive/status` and `journalctl -u atlas-resident-revive`).

## [0.5.2] - 2026-12-12

### Added

- [T-AM-18] The patrol never replaces a report that nobody delivered: before it publishes a new `REPORT-TO-SEND`, the waiting one is kept as `REPORT-TO-SEND.undelivered.<sha256>` (new helper `atlas/reports.py`; the patrol writes each run's text to its own staging file and the helper publishes it). At most `SENTINEL_UNDELIVERED_KEEP` archives are kept (default 20): the oldest by mtime are pruned first; archives made by the running publish go last, and the archive of the report that publish just replaced is never pruned by it, even when its mtime is older. Every archive that is pruned is named in `drift.log`. `atlas.py delivered` keeps its own archive of a report before it releases its temporary link (B-AM-14; D-AM-47, D-AM-48).
- [T-AM-18] The patrol raises the ALERT section `UNDELIVERED REPORTS` while any archive exists, so the LLM-free escalation reaches the human; the session sensor announces a new archive once (`UNDELIVERED REPORT archive: <name> (<n> waiting)`) (B-AM-17; D-AM-47, D-AM-48).
- [T-AM-18] `atlas.py delivered <sha256>` also clears every archive whose content has that sha256, with the same rename, re-check and trail as for the report itself; it succeeds when it cleared an archive even if no `REPORT-TO-SEND` with that sha256 waits (D-AM-48).
- [T-AM-19] Taint gate: after an untrusted read, a write destination the gate cannot resolve is denied with `copy-unresolved`, for more forms than before. Newly covered: every redirect that opens a file, `ln`, `tar`, `zip`, `find` (`-fprint`, `-exec`), and the command strings of `sudo -s`, `sudo -i` and `flock -c`; the shell keywords before a command (`if`, `then`, `do`, `!`, `{`) are skipped. Unresolved: a destination that expands (`$X`, a glob, a brace, `~user`), a program word that expands before two or more operands, a `tar` long option the gate does not know by its full name, a relative destination under a login shell, and a nested command line under `chroot`, `nsenter`, `unshare` or `sudo -R`. A destination the gate can state is recorded as before. Limits: the gate does not track `cpio`, `pax`, `7z`, `split`, `sed w`, `unzip` and `gzip FILE` as writers, and a variable program word with fewer than two operands is not judged (B-AM-15, B-AM-16, B-AM-22; D-AM-47).

### Changed

- [T-AM-18] A leftover `.REPORT-TO-SEND.done.*` file that `atlas.py delivered` removes is named in `drift.log`, and a restore of an undelivered report that fails leaves the file in place and names it on stderr and in `drift.log` (B-AM-18, B-AM-19; D-AM-47).
- [T-AM-19] The gate finds a command in backticks as a source of untrusted data, like `$( )`: a read of a log inside backticks taints the session as the `$( )` form does (B-AM-20; D-AM-47).

### Fixed

- [T-AM-19] Backticks inside single quotes, behind a backslash, in a comment and in a here-document with a quoted delimiter are literal text, not a command, and a quoted or escaped name such as `> "notes[1].txt"` is a literal file name (B-AM-20; D-AM-47).

Known limit (D-AM-49): on a file system without hard links, overlapping patrol runs are not safe, and a reader may see a report that is still being written.

### Upgrade notes

- Run from the new checkout of the tag (verify it first, see the README): re-run `sudo ./install.sh` with the same options as the existing installation (`--code`, `--state`, `--user`, and `--with-apache`, `--install-cron` or `--resident-user ...` only if you used them before). The sudoers drop-ins, the unit files, the timers and the crontab entry are unchanged in this release; the only change in `install.sh` is two more names in the list of state files that a copy of a checkout without git leaves out.
- The first `atlas.py check` after the upgrade shows the changed code tree, including the new file `atlas/reports.py`. Review it with `atlas.py show`, then `bless` once.
- You will see an `UNDELIVERED REPORTS` ALERT section as soon as one archive `REPORT-TO-SEND.undelivered.<sha256>` exists, also one that 0.5.1 left behind, and the escalation mails it if nobody acknowledges the alert or delivers the file. Deliver the file, then run `atlas.py delivered <sha256>` as the atlas user with the 64 hex digits from its name; the command removes the archive.
- New setting `SENTINEL_UNDELIVERED_KEEP` (default 20, an integer of at least 1) in `sentinel.env`. New short-lived hidden names in the state directory: `.REPORT-TO-SEND.new.*` (the patrol's staging file), `.REPORT-TO-SEND.aside.*` and `.REPORT-TO-SEND.arch.*` (the publish step), `.REPORT-TO-SEND.clear.*` (an archive being cleared). The next patrol publish recovers a `.new.*` or `.aside.*` file of a dead run (`atlas.py delivered` recovers an `.aside.*` one too), and the next `atlas.py delivered` puts a leftover `.clear.*` file back as its archive. A `.REPORT-TO-SEND.arch.*` file of a run that was killed is not cleaned up. It is normally a second name or a copy of a report that is still kept under its own name: compare its `sha256sum` with `REPORT-TO-SEND` and the `REPORT-TO-SEND.undelivered.*` files, and remove it by hand only when one of them has the same sha256; if none has, it is the only copy of that report, so deliver it before you remove it. A `REPORT-TO-SEND.tmp` left by a 0.5.1 patrol that was killed is not recovered: if one exists, read it, then remove it by hand.
- The Claude Code plugin is 0.5.2: restart the resident session (`sudo systemctl restart atlas-resident.service`) to load the new hooks.
- With the taint gate enabled, more commands are denied with `copy-unresolved` after an untrusted read: for example `cp data "$DEST"` or `tar -cf out-*.tar dir` (a destination that expands), and a relative destination under `sudo -i`. Run them again with a literal destination path.

## [0.5.1] - 2026-12-10

### Added

- [T-AM-14] Taint gate copy tracking: `docker cp`, `podman cp` and `nerdctl cp` out of a container register the host destination as a copy of untrusted data. A literal destination is recorded, also behind a wrapper with known options and behind an `env -S` string that is only space-separated words, and so is a stream copy (`docker cp c:/path -`) whose stdout goes to a plain file with `>` or `>>`. A destination the gate cannot resolve (an expanding word, a stream into a pipe, an `env -S` string with a backslash, `$`, a quote or `#`, an unknown wrapper option, a root or namespace changing wrapper such as `chroot`, `sudo -R`, `nsenter` or `systemd-run`) denies the command with `copy-unresolved` while the session reads untrusted data (D-AM-40, D-AM-42).
- [T-AM-16] Tests pin the README timing table to the unit files and `RUN_BUDGET`, and the sudoers lines quoted in `docs/security.md` to the sudoers examples (D-AM-40).

### Changed

- [T-AM-14] Nested directory wrappers (`env -C`, `sudo -D`, `--chdir`, chained) are resolved in execution order, both for source detection and for copy destinations (D-AM-40, D-AM-42).
- [T-AM-15] The `bus-alert` notice stays at-least-once: the state is saved only after the send, so after an escalation run killed in between, the next run sends again the events that are still due then (an event the resident handled in the meantime is not repeated); a notice is never dropped because of the kill. No behaviour change; the order (send, then save) is documented and pinned by tests (D-AM-41, B-AM-13).

### Fixed

- [T-AM-15] `install.sh` removes the staged `/etc/sudoers.d/.atlas.new` on every exit path, including TERM and INT; only the staged name is ever removed, never the live drop-in (B-AM-7; D-AM-40).
- [T-AM-15] `atlas.py delivered` renames the report to a private name, checks the sha256 again and then deletes it, or puts it back without replacing a newer report. An older undelivered report next to a newer one is kept as `REPORT-TO-SEND.undelivered.<sha256>` and named on stderr and in `drift.log`; the next `delivered` run handles leftovers of an interrupted run: a file already marked delivered (`.done.`) is removed whichever run left it, an undelivered one is restored or archived as `REPORT-TO-SEND.undelivered.<sha256>`, one that is not a readable regular file is left in place and reported on stderr and in `drift.log`, and a not yet verified file (`.delivered.`) of a run that is still alive is left alone (B-AM-12; D-AM-40).

### Upgrade notes

- Run from the new checkout of the tag (verify it first, see the README): re-run `sudo ./install.sh` with the same options as the existing installation (`--code`, `--state`, `--user`, and `--with-apache`, `--install-cron` or `--resident-user ...` only if you used them before). The sudoers drop-ins, the unit files and the timers are unchanged, and there is no new configuration.
- The first `atlas.py check` after the upgrade shows the changed code tree. Review it with `atlas.py show`, then `bless` once.
- New names in the state directory: the visible `REPORT-TO-SEND.undelivered.<sha256>` (an undelivered report that a newer one pushed aside: deliver it, then delete it by hand) and short-lived `.REPORT-TO-SEND.*` files that the next `atlas.py delivered` handles as described above (removes, restores or reports them; only the not yet verified file of a live run stays).
- The Claude Code plugin is 0.5.1: restart the resident session (`sudo systemctl restart atlas-resident.service`) to load the new hooks.
- With the taint gate enabled, a command that copies untrusted data to a destination the gate cannot resolve is now denied with `copy-unresolved`: run it again with a literal destination path and without such a wrapper.

## [0.5.0] - 2026-12-05

### Added

- [T-AM-8] SE-8: the LLM-free escalation mails alert-level bus events nobody handled, as one `bus-alert` notice (new `sentinel/bus_alerts.py`, state `runtime/bus-alerts.json` and `.lock`). Without a responsive resident (not configured, `RESIDENT-OFF`, `resident-dead`, `resident-unresponsive`) every `alert` or `critical` event of the last 6 h is due at once, also on a host that never had a resident; with a resident present an event is due after `SENTINEL_BUS_ALERT_MAX_AGE` minutes (default 45, `0` = off) unless the resident re-armed its sensor or ran `ack` or `bless` after it. At most one notice per 30 minutes and 20 lines; at-least-once delivery (D-AM-20, D-AM-28).
- [T-AM-8] `SENTINEL_BUS_ALERT_MAX_AGE` in `docs/configuration.md` and `examples/sentinel.env`; the log lines `bus alerts: ...`, `skipped: <step> (run budget spent, retried next run)`, `MAIL FAILED: <kind>` and `resident sensor: start time not readable` (D-AM-20).
- [T-AM-12] `atlas.py delivered` deletes `REPORT-TO-SEND` after the resident delivered it (re-reads mtime and bytes right before the unlink, exit 3 when the patrol rewrote it, exit 1 when there is no file), appends a `drift.log` line and emits the `atlas.report-delivered` bus event; the resident sudoers alternation is `(show|check|bless|ack|delivered)` (AG-9; D-AM-23).
- [T-AM-10] The snapshot gains the `groups` and `persist_files` sections: group membership including primary-gid members and gid-0 groups, and mode, owner and hash of the files in `sshd_config.d`, `profile.d`, `cron.hourly`, `cron.daily`, `cron.weekly`, `cron.monthly` and of `/etc/crontab`; unit drop-ins are hashed and symlinked units recorded; keys in `authorized_keys2` are merged into the account's fingerprints (AT-7, AT-8; D-AM-24, D-AM-27, D-AM-30).
- [T-AM-11] The taint gate treats mail spools, container logs (`docker`, `podman`, `nerdctl`, `kubectl`, `crictl`, `ctr`, compose, `docker cp` out) and mail readers as untrusted sources; it tracks background Bash by task id, output file and notification; `dpkg-query -W` read-only forms are allowed while tainted (AG-3, AG-6, AG-9; D-AM-22, D-AM-29).
- [T-AM-13] README, architecture, security, quickstart and compatibility docs describe all of the above; a test requires the `[0.5.0]` section to carry upgrade notes (D-AM-3).

### Changed

- [T-AM-8] The escalation steps run in a fixed order (checks, alarms, acknowledgement notice, bus alerts, drain, digest, result) and each retry-safe step gets `min(cap, rest of the 240 s run budget)` or is skipped; `TimeoutStartSec` of `sentinel-escalation.service` is `300` (was `120`); the heartbeat GET runs before the `ok (` line, which stays the last line of a clean run (D-AM-20).
- [T-AM-9] The installer fails closed: every system change goes through one wrapper, the first failed step stops the run with `install: step <name> failed (exit <n>); changed so far: <list>` on stderr and exit 1 (2 stays for usage errors). The sudoers drop-in is staged, validated with `visudo -cf` and renamed; a template that renders empty or leaves a placeholder stops the install; `--with-apache` needs `a2disconf` and a passing `apache2ctl configtest` before it starts and disables the snippet again when the test fails afterwards (IN-5, B-AM-5; D-AM-25, D-AM-26).
- [T-AM-9] A re-run with a kept `/etc/atlas/resident.env` reports the values of the file (last assignment wins, as the launcher reads it) and lists explicit flags that differ as ignored; the heading and the bypass warning follow the file (IN-8; D-AM-26).
- [T-AM-10] The `ssh_logins` sensor reads the journal units `ssh` and `sshd`; the `silent` verdict looks only at lines whose source is `systemd[1]:`; an error in `persist_files` makes only that path UNKNOWN (error key `section:path`), the rest of the diff is still shown (AT-4b, AT-8; D-AM-24, D-AM-27).
- [T-AM-10] The sudoers example: three lines changed (`journalctl -u ssh -u sshd`, `test -s` and `ssh-keygen -lf` accept `authorized_keys2`), one added (`sha256sum` for the six persistence directories and `/etc/crontab`, used only after a permission error) (D-AM-24).
- [T-AM-11] While tainted, only the subagent `atlas-resident:log-reader` may be launched (a bare `log-reader` is denied) and `TaskStop` is denied; a subagent first seen under a tainted parent starts tainted (AG-4, AG-12; D-AM-22, D-AM-29).
- [T-AM-11] The gate follows `cd` (not `CDPATH`) and the directory options `env -C`, `sudo -D`, `--chdir`, and joins backslash-newline before it classifies (AG-10; D-AM-22).
- [T-AM-12] The alert procedure texts (skill, `AGENTS.md`, `docs/resident.md`) name `atlas-resident:log-reader`, use `untrusted-export` instead of a grep in the main session, say how `REPORT-TO-SEND` is deleted and say that an unhandled alert-level event is mailed after `SENTINEL_BUS_ALERT_MAX_AGE` minutes (AG-9; D-AM-23).
- [T-AM-12] The live stream reads `ssh.service` and `sshd.service`; an `Accepted` line from either unit gives the same event (AT-8; D-AM-24).
- [T-AM-13] Documented: the HTTP probes alarm on the first failed patrol, there is no hysteresis (D-AM-21; no code changed).

### Fixed

- [T-AM-9] A `crontab -l` that fails for any reason other than "no crontab for the user" never rewrites the crontab, and `uninstall.sh` reads the crontab once and exits 1 instead of printing `done` when it could not handle it (IN-5; D-AM-25).
- [T-AM-9] A failed `useradd`, `daemon-reload` or unit render no longer ends in a `done` and a green summary; the summary lists only steps that completed (IN-5; D-AM-25).
- [T-AM-8] A state or router value too large for a float no longer crashes the bus alert state loader; a router entry dated in the future cannot silence a `critical` (D-AM-28).
- [T-AM-11] `taint-registry remove` no longer follows a symlink, keeps the owner and mode of the registry and exits 1 when the lock file is missing; a registry that cannot be read, or holds an invalid entry, taints every read instead of being treated as empty (AG-5; D-AM-22).
- [T-AM-11] `start-resident.sh` compares the screen session name as a string (AG-17; D-AM-22).
- [T-AM-10] The `groups` section lists a user whose primary group has the user's name (D-AM-30).

### Security

- [T-AM-11] The `TAINT_SWITCH` override of the emergency switch file is honoured only with `TAINT_GATE_TEST=1`; in production only `/etc/claude-taint-gate.off` counts (AG-13; D-AM-22).
- [T-AM-8] Bus text in the `bus-alert` mail is cleaned and bounded (200 characters per line), never reaches the subject, and the state is keyed by a digest of the fingerprint, never by text (D-AM-20).
- [T-AM-9] A sudoers file that fails validation is never installed and the staged `.atlas.new` is removed (D-AM-25).
- [T-AM-10] The persistence files are read without sudo (`lstat`, `O_NOFOLLOW` open) and `sudo sha256sum` is used only after a permission error and only for a path that matches the sudoers pattern (D-AM-24, D-AM-27).
- [T-AM-12] The resident account can delete a delivered report without write access to the state directory, through one fixed sudoers alternation (D-AM-23).

### Upgrade notes

- Run from the new checkout of the tag (verify it first, see the README): re-run `sudo ./install.sh` with the same options as the existing installation (`--code`, `--state`, `--user`, and `--with-apache`, `--install-cron` or `--resident-user ...` only if you used them before). Re-running `install.sh` is required: it re-renders the escalation unit (`TimeoutStartSec=300`, then `daemon-reload`), installs the new `sentinel/bus_alerts.py` with the code, and installs the sudoers drop-in with **3 lines changed and 1 added** (verbatim in `examples/sudoers.d/atlas`). The installer now stops at the first failed step and prints the step and the list of changes: fix the cause and run it again. It writes a `visudo -cf`-validated file or nothing. `--with-apache` now needs `a2disconf` and a passing `apache2ctl configtest`.
- The first `atlas.py check` after the upgrade shows drift once: `+ ADDED groups`, `+ ADDED persist_files`, `accounts.<user>.keys ... [authorized_keys2]` on a host that has that file, plus the changed escalation unit file and the sudoers drop-in. Review it with `atlas.py show`, then `bless` once.
- The first escalation run after the upgrade can send one `bus-alert` notice that lists the unhandled alert-level events of the last 6 hours (at most 20 lines; the rest follows later). On a host without a resident every such event is listed.
- Restart the resident session (`sudo systemctl restart atlas-resident.service`) to load plugin 0.5.0 (the gate and the skill changed).
- A copy of the reader under the bare name `log-reader` no longer works while the session is tainted: use the plugin's `atlas-resident:log-reader`.
- If `gate.log` shows `registry-unreadable`, the copy registry is unreadable or root-owned (an older `taint-registry remove` run as root left it so): `chown` `~/.claude/taint/artifacts.json` and `~/.claude/taint/.lock` to the account that runs the gate. `taint-registry remove` needs the `.lock` file to exist.
- `--with-apache` now needs `a2disconf` (the package that has `a2enconf`) and a passing `apache2ctl configtest` before the install starts.
- Optional: `SENTINEL_BUS_ALERT_MAX_AGE` in `sentinel.env` (minutes an alert-level event may wait for the resident; default 45, `0` = the age rule is off and only a missing or unresponsive resident triggers the notice).
- `REPORT-TO-SEND` is deleted with `/usr/bin/python3 <code>/atlas/atlas.py delivered` (run as the Atlas user through sudo, like `ack`): re-install your resident sudoers drop-in from `examples/sudoers.d/atlas-resident`, whose alternation is now `(show|check|bless|ack|delivered)`.
- Hosts without a resident now get alert-level notices too: with no resident configured or responsive the notice is sent whatever `SENTINEL_BUS_ALERT_MAX_AGE` says.

## [0.4.0] - 2026-12-05

### Added

- [T-AM-7] `VERSION` file, `atlas.py --version` (prints the file next to the code, or `unknown`), this changelog, and a test that keeps `VERSION`, the plugin version and the README install tag in agreement (D-AM-3).
- [T-AM-2] `web.sensitive-hit` knows about catch-all pages: a 2xx `text/html` answer on a non-HTML sensitive path, and a body size already seen for two or more distinct sensitive paths on the same vhost within 24 h, are `warning` with `fallback` evidence instead of `critical`. The Apache snippet logs `"%{Content-Type}o"` (D-AM-5).
- [T-AM-3] The session sensor `--once` shares the seen file with its follower and advances the bus mark (`sensor-bus-mark` = `offset inode size hash`): a re-arm prints nothing it already showed and replays across a bus rotation (D-AM-7).
- [T-AM-4] `start-resident.sh` exports `SENTINEL_ATLAS` and `ATLAS_CODE` to the harness (D-AM-11).
- [T-AM-6] The bus UNKNOWN event carries `reasons`, `findings` (bounded lists) and `findings_more`; a sensor may print findings on stdout with exit 2 (D-AM-10).
- [IN-10] `examples/sentinel.env` shows `SENTINEL_RESIDENT_SENSOR_MAX_AGE` (and `SENTINEL_MAIL_CMD`) as commented keys; a test requires every key of the table in `docs/configuration.md` to appear there.

### Changed

- [T-AM-1] The escalation unit has `SuccessExitStatus=1`: exit 1 means "a problem was reported" (success for systemd), exit 2 means "no recipient / unsafe state" and a signal is a failure (D-AM-1).
- [T-AM-1] ALERT bodies carry stable facts (condition and threshold); the live values are in `atlas.py show`. One re-alert per standing alarm is expected after the upgrade because the body text changed.
- [T-AM-3] The critical events are never dropped by the wake budget; the operator-side session sensor loads only an allowlist from `sentinel.env` (`SENTINEL_LANG`, `_WAKE_MAX_PER_HOUR`, `_INTERVAL`, `_ONCE_SETTLE`, `_FOLLOW_RETRY`): every path and command setting, `SENTINEL_BUS_CMD` included, comes from its own environment; the escalation line shown to the agent is cleaned (D-AM-7, D-AM-8).
- [T-AM-4] A tainted session may run the two sensor forms (`--once`, `--once --reset`). Program-name taint: every word of a command is a candidate program, with exemptions only for data-only options of name-argument programs (`NAME_ARG_TABLE` in `agent/claude-code/hooks/tg_classify.py`); `apt-get`, `apt-mark`, `man`, `rg` and `less` taint (D-AM-12, D-AM-14).
- [T-AM-4] The resident sudoers rule and every documented bless/ack command use the full `/usr/bin/python3` (D-AM-13).
- [T-AM-5] The installer installs the code root-owned from `git archive HEAD`: uncommitted changes are not installed (a warning names them), ignored files never are, a tarball checkout gets a filtered copy. Git runs as the checkout owner with hooks and fsmonitor off (a checkout owned by another user needs `runuser` or `setpriv`). State subdirectories and files are written as the atlas user; a symlinked or foreign-owned subdirectory is skipped with a warning (D-AM-9).
- [T-AM-6] Sensor protocol: exit 2 may carry findings on stdout; exit 1 with an empty stdout is UNKNOWN. `atlas.py check` prints the UNKNOWN block and the diff of the sections that did measure (exit 2, `bless` still refused) (D-AM-10).
- [T-AM-7] README install line is `v0.4.0` (it said `v0.3.1`, 100+ commits behind the documented flags); the docs describe the behaviour above, list all six escalation kinds (`resident-unresponsive` was missing), the `check_last_match` job helper, and say that `resident.env` is parsed, never sourced.
- [T-AM-7] The plugin version is `0.4.0` (the manifest said `0.3.2`, a tag that never existed).

### Fixed

- [T-AM-6] Silent-failure markers include `Deactivated successfully`; job last lines are cleaned (printable, 120 characters); placeholders inside values are not expanded (single-pass `t`); an uncaught exception in a sensor is UNKNOWN (exit 2), not the "findings" exit 1 of a traceback (D-AM-10).
- [T-AM-5] `--state` refuses system roots and a non-empty foreign directory without `sentinel.env`; `uninstall.sh --purge` refuses a directory without `sentinel.env`; an in-place install that is not owned by root prints a warning (D-AM-9).
- [T-AM-7] Docs drift: a screen-only resident cannot be seen by `screen -ls` run as the atlas user (prefer the unit, documented); the uninstall step already removes `atlas-resident.service` (the quickstart told the reader to do it by hand).

### Security

- [T-AM-3] The session sensor no longer lets `sentinel.env` (owned by the atlas account) name a program, a state directory or a file to write for a process running as the operator (D-AM-8).
- [T-AM-4] The sudoers rule accepts only `/usr/bin/python3`: a bare `python3` through `env` would search a `PATH` the resident account can plant (D-AM-13); the taint gate classifies by program name over every word (D-AM-12, D-AM-14).
- [T-AM-5] Root never runs git hooks or fsmonitor of a checkout the agent account may own, and never installs ignored or untracked files (D-AM-9).
- [T-AM-2] A repeated body size across sensitive paths downgrades a hit to `warning` (never silent: the event and its `fallback` evidence stay on the bus); the memory is in-process, so a stream restart clears it (D-AM-5).

### Upgrade notes

- Run from the new checkout of the tag (verify it first, see the README): `sudo ./install.sh --with-apache --install-cron`. The installer re-renders the units (and runs `daemon-reload`), re-installs the sudoers drop-in and replaces the code directory; it never overwrites `sentinel.env` or the baseline.
- Redeploy the Apache snippet to get the Content-Type field: it is installed with `--with-apache`; by hand, copy `sentinel/apache/sentinel-sensitive.conf` to `/etc/apache2/conf-available/`, `sudo a2enconf sentinel-sensitive`, `sudo apache2ctl configtest`, `sudo systemctl reload apache2`. The old log format keeps working with the size rule only.
- Expect one re-alert from the changed ALERT texts.
- After the install `atlas.py check` shows drift in the code and unit sections (the unit files and the sudoers drop-in changed): review it, then `bless`.
- Restart the resident harness (`sudo systemctl restart atlas-resident.service`) to pick up the new plugin version and the exported `SENTINEL_ATLAS` and `ATLAS_CODE`.
- If you set `SENTINEL_BUS_CMD` in `sentinel.env` for the session sensor, move it to the sensor's own environment: the sensor now ignores it in the file.
- If your resident runs the documented bless/ack through sudo with a bare `python3`, switch to `/usr/bin/python3` (and re-install your resident sudoers drop-in from `examples/sudoers.d/atlas-resident`).

## [0.3.1] - 2026-10-29

See the git history (`git log v0.3.0..v0.3.1`).

## [0.3.0]

See the git history.
