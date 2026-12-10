#!/usr/bin/env python3
"""README.md states facts that are cheap to check against the repository."""

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text()

NAMED_FILES = (
    "examples/resident/resident.env",
    "examples/resident/start-resident.sh",
    "examples/systemd/atlas-resident.service",
    "examples/sudoers.d/atlas-resident",
    "sentinel/units/verify-hardening.sh",
    "sentinel/notify.py",
    "sentinel/mailfmt.py",
    "sentinel/digest.py",
    "docs/quickstart.md",
    "docs/compatibility.md",
)


def files_block():
    return README.split("### Files, one line each", 1)[1].split("```text", 1)[1].split("```", 1)[0]


class ReadmeFacts(unittest.TestCase):
    def test_named_files_exist_and_are_listed(self):
        for rel in NAMED_FILES:
            self.assertTrue((ROOT / rel).exists(), rel)
            self.assertIn(rel.rsplit("/", 1)[-1], README, rel)

    def test_files_table_modules_exist(self):
        block = files_block()
        for name in (
            "notify.py",
            "mailfmt.py",
            "digest.py",
            "verify-hardening.sh",
            "resident.env",
            "start-resident.sh",
        ):
            self.assertIn(name, block, name)

    def test_atlas_py_rows_name_every_command(self):
        src = (ROOT / "atlas" / "atlas.py").read_text()
        table = re.search(r"COMMANDS = \{(.*?)\n\}", src, re.S).group(1)
        self.assertIn('"ack"', table)
        row = next(ln for ln in README.splitlines() if ln.startswith("| `atlas/atlas.py`"))
        self.assertIn("(`ack`)", row)
        line = next(ln for ln in files_block().splitlines() if ln.strip().startswith("atlas.py"))
        self.assertIn("ack", line)

    def test_config_keys_documented_in_readme(self):
        conf = (ROOT / "docs" / "configuration.md").read_text()
        for key in ("SENTINEL_WEB_LOG", "HTTP_SITES_DIR", "SENTINEL_MAIL_CMD"):
            self.assertIn(key, conf, key)
            self.assertIn(key, README, key)

    def test_test_count_wording(self):
        self.assertNotIn("about 1,100 tests", README)
        self.assertIn("about 1,300 tests", README)
        self.assertIn("SENTINEL_*", README.split("## Tests", 1)[1])

    def test_more_links(self):
        more = README.split("More: [docs/architecture.md]", 1)[1]
        self.assertIn("docs/quickstart.md", more)
        self.assertIn("docs/compatibility.md", more)

    def test_toolset_and_resident_env(self):
        self.assertIn("RESIDENT_PLUGINS", README)
        self.assertIn("RESIDENT_MCP_CONFIG", README)
        self.assertIn("/etc/atlas/resident.env", README)
        self.assertIn("RESIDENT_NOTES_DIR", README)


class VersionAgreement(unittest.TestCase):
    """D-AM-3: one release number in four places, and a changelog section for it."""

    def version(self):
        return (ROOT / "VERSION").read_text().strip()

    def test_version_file_plugin_readme_and_cli_agree(self):
        v = self.version()
        self.assertRegex(v, r"^\d+\.\d+\.\d+$")
        plugin = json.loads((ROOT / "agent/claude-code/.claude-plugin/plugin.json").read_text())
        self.assertEqual(plugin["version"], v)
        self.assertEqual(re.findall(r"(?m)^git checkout v(\S+)$", README), [v])
        self.assertIn("verify-tag v" + v, README)
        r = subprocess.run(
            [sys.executable, "-I", str(ROOT / "atlas" / "atlas.py"), "--version"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual((r.returncode, r.stdout.strip()), (0, v), r.stderr)

    def test_changelog_has_the_release_section_naming_every_task(self):
        text = (ROOT / "CHANGELOG.md").read_text()
        self.assertIn("## [%s] - " % self.version(), text)
        section = text.split("## [%s]" % self.version(), 1)[1].split("\n## [", 1)[0]
        # D-AM-3: the release section names the tasks of its own batch (0.5.0: T-AM-8..12);
        # T-AM-1..6 belong to the 0.4.0 section, which stays in the file
        for n in range(8, 13):
            self.assertIn("[T-AM-%d]" % n, section)
        for part in (
            "### Added",
            "### Changed",
            "### Fixed",
            "### Security",
            "### Upgrade notes",
        ):
            self.assertIn(part, section)

    def test_release_section_has_upgrade_notes_with_the_deploy_steps(self):
        # D-AM-3: an operator upgrades from the notes; no [Unreleased] heading may be left behind
        text = (ROOT / "CHANGELOG.md").read_text()
        self.assertNotIn("## [Unreleased]", text)
        section = text.split("## [%s]" % self.version(), 1)[1].split("\n## [", 1)[0]
        self.assertIn("### Upgrade notes", section)
        notes = section.split("### Upgrade notes", 1)[1]
        for word in ("install.sh", "TimeoutStartSec=300", "SENTINEL_BUS_ALERT_MAX_AGE", "atlas.py delivered", "bless"):
            self.assertIn(word, notes, word)

    def test_no_stale_release_number_in_the_docs(self):
        for rel in ["README.md"] + sorted(str(p.relative_to(ROOT)) for p in (ROOT / "docs").glob("*.md")):
            self.assertNotRegex((ROOT / rel).read_text(), r"v0\.3\.", rel)


def timing_rows():
    """The README timing table rows, keyed by the first cell without its backticks."""
    table = README.split("| What | When | Budget |", 1)[1].split("\n\n", 1)[0]
    rows = {}
    for ln in table.splitlines():
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        if len(cells) == 3 and not set(cells[0]) <= set("-"):
            rows[cells[0].strip("`")] = cells
    return rows


def unit_value(rel, key):
    found = re.findall(r"^%s=(.*?)\s*$" % re.escape(key), (ROOT / rel).read_text(), re.M)
    assert len(found) == 1, (rel, key, found)
    return found[0]


class TimingTableMatchesUnits(unittest.TestCase):
    """D-AM-40: the README timing table states values that live as single literals in units and scripts."""

    def row(self, name):
        return timing_rows()[name]

    def test_escalation_timeout_and_run_budget(self):
        budget_cell = self.row("escalation.sh")[2]
        timeout = int(re.search(r"(?<![\w.])(\d+) s \(`TimeoutStartSec`", budget_cell).group(1))
        run_budget = int(re.search(r"run budget is (\d+) s(?![\w])", budget_cell).group(1))
        unit = unit_value("sentinel/units/sentinel-escalation.service", "TimeoutStartSec")
        script = (ROOT / "sentinel" / "escalation.sh").read_text()
        code_budget = int(re.search(r"^RUN_BUDGET=(\d+)(?:[ \t]+#.*|[ \t]*)$", script, re.M).group(1))
        self.assertRegex(unit, r"\d+\Z")
        self.assertEqual(timeout, int(unit))
        self.assertEqual(run_budget, code_budget)
        self.assertLess(code_budget, int(unit))

    def test_escalation_schedule_and_memory(self):
        row = self.row("escalation.sh")
        cal = re.search(r"`OnCalendar=([^`]+)`", row[1]).group(1)
        self.assertEqual(cal, unit_value("sentinel/units/sentinel-escalation.timer", "OnCalendar"))
        mem = unit_value("sentinel/units/sentinel-escalation.service", "MemoryMax")
        self.assertTrue(mem.endswith("M"))
        self.assertRegex(row[2], r", %s MB(?!\w)" % re.escape(mem.rstrip("M")))

    def test_stream_watchdog_and_memory(self):
        cell = " ".join(self.row("stream.py")[1:])
        unit = "sentinel/units/sentinel-stream.service"
        for fmt, key in (("systemd watchdog %s s", "WatchdogSec"), ("%s MB", "MemoryMax"), ("%s CPU", "CPUQuota")):
            value = unit_value(unit, key).rstrip("M").replace("%", " %")
            self.assertRegex(cell, r"(?<![\w.])%s(?!\w)" % re.escape(fmt % value), key)

    def test_cron_lines(self):
        cron = (ROOT / "sentinel" / "units" / "crontab.example").read_text()
        patrol = re.search(r"cron `([^`]+)`", self.row("patrol.sh")[1]).group(1)
        self.assertRegex(cron, r"(?m)^%s " % re.escape(patrol))
        retention = self.row("snapshot retention")
        sched = re.search(r"cron `([^`]+)`", retention[1]).group(1)
        days = re.search(r"older than (\d+) days", retention[2]).group(1)
        self.assertRegex(cron, r"(?m)^%s .*-mtime \+%s " % (re.escape(sched), days))


if __name__ == "__main__":
    unittest.main()
