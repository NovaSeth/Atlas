#!/usr/bin/env python3
"""Operator docs match the shipped behaviour of the audit plan (items 1, 4, 5, 7-10, 14, 23)."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = {
    n: (ROOT / n).read_text()
    for n in (
        "README.md",
        "AGENTS.md",
        "docs/resident.md",
        "docs/configuration.md",
        "agent/claude-code/skills/atlas-resident/SKILL.md",
    )
}
NEW_ENV = (
    "SENTINEL_AGENT_SUDO_USERS",
    "SENTINEL_DIGEST_HOUR",
    "SENTINEL_SUDO_EXE",
    "SENTINEL_WAKE_MAX_PER_HOUR",
    "SENTINEL_HEARTBEAT_URL",
    "SENTINEL_RESIDENT_SENSOR_MAX_AGE",
    "SENTINEL_BUS_ALERT_MAX_AGE",  # D-AM-20: the escalation mails unhandled alert-level bus events
)


def configuration_env_keys():
    """D-AM-3: the SENTINEL_* keys come from the table in docs/configuration.md, not from a hand-written list."""
    text = (ROOT / "docs" / "configuration.md").read_text()
    return sorted(set(re.findall(r"(?m)^\| `(SENTINEL_[A-Z0-9_]+)` \|", text)))


class OperatorDocs(unittest.TestCase):
    def test_no_bare_touch_acknowledgement(self):
        for name, text in DOCS.items():
            self.assertIsNone(re.search(r"touch \S*ALERT\.acked", text), name)
        for name in (
            "README.md",
            "AGENTS.md",
            "docs/resident.md",
            "agent/claude-code/skills/atlas-resident/SKILL.md",
        ):
            self.assertIn("atlas.py ack", DOCS[name], name)

    def test_agent_account_is_not_trusted(self):
        self.assertNotRegex(DOCS["docs/resident.md"], r"SENTINEL_TRUSTED_SUDO_USERS=\S*ops")
        self.assertIn("SENTINEL_AGENT_SUDO_USERS", DOCS["docs/resident.md"])
        self.assertIn("atlas-resident", DOCS["docs/resident.md"])
        self.assertNotIn("planned for the plugin", DOCS["docs/resident.md"])

    def test_configuration_documents_new_keys_and_runtime(self):
        for k in NEW_ENV:
            self.assertIn(k, DOCS["docs/configuration.md"], k)
        self.assertIn("runtime/", DOCS["docs/configuration.md"])
        self.assertNotIn("/var/tmp/sentinel", DOCS["docs/configuration.md"])

    def test_every_documented_env_key_is_in_the_template(self):
        keys = configuration_env_keys()
        self.assertGreater(len(keys), 10, keys)
        self.assertTrue(set(NEW_ENV) <= set(keys), "the pinned keys come from the table")
        template = (ROOT / "examples" / "sentinel.env").read_text()
        for k in keys:
            self.assertRegex(
                template,
                r"(?m)^#? ?%s=" % k,
                k + " is missing from examples/sentinel.env",
            )

    def test_every_escalation_kind_is_documented(self):
        # IN-9: the README and the architecture list four kinds while the script reports six
        kinds = sorted(
            set(
                re.findall(
                    r"add_problem ([a-z-]+) ",
                    (ROOT / "sentinel" / "escalation.sh").read_text(),
                )
            )
        )
        self.assertIn("resident-unresponsive", kinds)
        readme = DOCS["README.md"].split("### Nobody is home", 1)[1].split("\n## ", 1)[0]
        arch = (ROOT / "docs" / "architecture.md").read_text()
        for k in kinds:
            self.assertIn(k, readme, "README Nobody is home: " + k)
            self.assertIn(k, arch, "docs/architecture.md: " + k)

    def test_readme_install_from_a_signed_tag_and_contributing(self):
        r = DOCS["README.md"]
        self.assertIn("verify-tag", r)
        self.assertIn("Conventional Commits", r)
        self.assertNotIn("Subagent calls are not gated", r)


class ProcedureTexts(unittest.TestCase):
    """D-AM-23, D-AM-24 and T-AM-8: the three procedure texts name the real tools and the whole escalation rule."""

    NAMES = ("AGENTS.md", "docs/resident.md", "agent/claude-code/skills/atlas-resident/SKILL.md")

    def test_texts_name_the_quarantined_reader_the_export_tool_and_the_delivered_verb(self):
        for name in self.NAMES:
            text = DOCS[name]
            self.assertIn("atlas-resident:log-reader", text, name)
            self.assertIn("untrusted-export", text, name)
            self.assertIn("atlas.py delivered <sha256>", text, name)
            self.assertIn("sha256sum", text, name)

    def test_no_bare_reader_name_in_a_command_or_subagent_position(self):
        for name in self.NAMES:
            self.assertNotRegex(DOCS[name], r"`log-reader`", name)
            self.assertNotRegex(DOCS[name], r"(?<!atlas-resident:)log-reader subagent", name)

    def test_no_grep_of_a_log_in_the_main_session_and_no_delete_by_hand(self):
        for name in self.NAMES:
            self.assertNotIn("grep -F", DOCS[name], name)
            self.assertNotIn("then delete it", DOCS[name], name)
        for name in ("README.md", "docs/configuration.md", "examples/bridges.d/README.md"):
            text = (ROOT / name).read_text()
            self.assertNotRegex(text, r"delete (it )?after delivering|then delete it|and then\s+deletes", name)

    def test_resident_doc_names_the_once_sensor_not_a_monitor_tool(self):
        self.assertNotIn("its Monitor tool", DOCS["docs/resident.md"])
        self.assertIn("--once", DOCS["docs/resident.md"].split("## 1.", 1)[0])

    def test_unhandled_bus_alert_sentence_is_in_all_three(self):
        for name in self.NAMES:
            text = " ".join(DOCS[name].split())
            self.assertIn("SENTINEL_BUS_ALERT_MAX_AGE", text, name)
            self.assertIn("45 minutes", text, name)
            self.assertIn("mailed at once", text, name)
