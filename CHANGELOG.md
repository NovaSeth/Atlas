# Changelog

All notable changes to Atlas are listed here, one section per release tag
([Keep a Changelog](https://keepachangelog.com/en/1.1.0/) style). The release number is the `VERSION` file;
`python3 atlas/atlas.py --version` prints it. The bracketed IDs name the work item behind each line.

## [Unreleased]

Nothing yet.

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
