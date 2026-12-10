#!/usr/bin/env python3
"""Security and architecture docs carry the threat model (audit 13), C4 diagrams with trust boundaries (audit 24)
and the compatibility matrix (audit 22)."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEC = (ROOT / "docs" / "security.md").read_text()
ARCH = (ROOT / "docs" / "architecture.md").read_text()
FENCE = "`" * 3


class Docs(unittest.TestCase):
    def test_threat_model(self):
        self.assertIn("## Threat model", SEC)
        tm = SEC.split("## Threat model", 1)[1]
        for word in (
            "root",
            "notification channel",
            "host failure",
            "Atlas account",
            "model provider",
            "IP addresses",
            "user names",
            "GDPR",
            "pseudonymisation",
        ):
            self.assertIn(word, tm, word)

    def test_c4_diagrams_with_boundaries(self):
        for kind in ("C4Context", "C4Container"):
            block = re.search(FENCE + r"mermaid\s*\n%s\n(.*?)" % kind + FENCE, ARCH, re.S)
            self.assertTrue(block, kind)
            self.assertGreaterEqual(block.group(1).count("Boundary("), 3, kind)

    def test_layer_table_names_the_heartbeat(self):
        self.assertIn("SENTINEL_HEARTBEAT_URL", ARCH.split("## When a layer dies", 1)[1])

    def test_compatibility_matrix(self):
        text = (ROOT / "docs" / "compatibility.md").read_text()
        for word in ("2.1.306", "agent_id", "promptSource", "queued_command", "transcript-format-unknown", "_EXE"):
            self.assertIn(word, text, word)


class DocsSweepA27(unittest.TestCase):
    """A27: the docs follow A21-A26 and carry no limit that those tasks fixed."""

    @staticmethod
    def _doc(*parts):
        return ROOT.joinpath(*parts).read_text()

    def _all(self):
        docs = [self._doc("README.md"), self._doc("AGENTS.md")]
        docs += [p.read_text() for p in sorted((ROOT / "docs").glob("*.md"))]
        docs.append(self._doc("agent", "claude-code", "skills", "atlas-resident", "SKILL.md"))
        return docs

    def test_user_manager_filter_is_documented(self):
        text = self._doc("docs", "configuration.md") + self._doc("docs", "architecture.md")
        self.assertIn("user@<uid>.service", text)
        self.assertIn("4294967294", text)

    def test_force_push_fallback_is_documented(self):
        contributing = self._doc("README.md").split("## Contributing", 1)[1]
        self.assertIn("force-push", contributing)
        self.assertIn("merge base", contributing)

    def test_wake_summary_is_once_per_closed_window(self):
        for name in ("architecture.md", "resident.md", "configuration.md"):
            self.assertIn("after the window closes", self._doc("docs", name), name)
        for text in self._all():
            self.assertNotIn("when an hour closes with suppressed events", text)
            self.assertNotIn("Over the limit the sensor prints one", text)

    def test_origin_rule_is_consistent(self):
        self.assertIn("explicit null", self._doc("docs", "compatibility.md"))
        readme = self._doc("README.md")
        self.assertIn("`origin`", readme.split("Only a **verified human message**", 1)[1][:700])

    def test_origin_shapes_match_the_code(self):
        readme = self._doc("README.md").split("Only a **verified human message**", 1)[1][:900]
        compat = self._doc("docs", "compatibility.md")
        for text in (readme, compat):
            self.assertIn('"human"', text)
            self.assertIn('{"kind": "human"}', text)
            self.assertIn("no `origin` key", text)
        for text in self._all():
            self.assertNotIn("must be absent or an object whose", text)

    def test_release_example_verifies_and_repo_is_public(self):
        # D-AM-3: the README example names the release this tree is (v0.5.0)
        self.assertIn("verify-tag v0.5.0", self._doc("README.md"))
        self.assertNotIn("**Private repository?**", self._doc("docs", "quickstart.md"))


import sys  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_sudoers_rules import ATLAS, RESIDENT, rules  # noqa: E402

# D-AM-40: one entry per command line of examples/sudoers.d/atlas. A new line fails the test until this list
# and docs/security.md ("Through sudo") name its program.
ATLAS_COMMAND_BASENAMES = (
    [
        "ss",
        "sha256sum",
        "ls",
        "ls",
        "test",
        "find",
        "certbot",
        "ufw",
        "fail2ban-client",
        "docker",
        "journalctl",
    ]  # FIXED
    + ["cat", "sha256sum"]  # APACHE
    + ["sha256sum"] * 4  # HASH
    + ["test", "test", "test", "ls", "find"]  # LIST
    + ["ssh-keygen", "ssh-keygen"]  # KEYS
    + ["crontab", "journalctl", "journalctl"]  # LOGS
)


def command_lines(path):
    """Command lines of a sudoers template: every rule line that starts with an absolute path."""
    lines = []
    for ln in rules(path).splitlines():
        ln = ln.strip()
        ln = re.sub(r"^Cmnd_Alias \w+ = ", "", ln).rstrip("\\").rstrip().rstrip(",")
        if ln.startswith("/usr/"):
            lines.append(ln)
    return lines


def render(path):
    return (
        path.read_text()
        .replace("@ATLAS_USER@", "atlas")
        .replace("@RESIDENT_USER@", "ops")
        .replace("@ATLAS_STATE@", "/var/lib/atlas")
        .replace("@ATLAS_CODE@", "/opt/atlas")
    )


class SudoersQuotesMatchTemplates(unittest.TestCase):
    """D-AM-40: docs/security.md quotes sudoers lines and lists the commands; both follow the templates."""

    def through_sudo(self):
        return SEC.split("Through `sudo`", 1)[1].split("Without `sudo`", 1)[0]

    def test_verbatim_quotes_occur_in_the_named_template(self):
        quoted = []
        for m in re.finditer(FENCE + r"\n(.*?)" + FENCE, SEC, re.S):
            lead = SEC[: m.start()].rsplit("\n\n", 1)[-1]
            for ln in m.group(1).splitlines():
                if ln.strip().startswith("/usr/"):
                    quoted.append((ln.strip(), lead))
        prose = re.sub(FENCE + r".*?" + FENCE, "", SEC, flags=re.S)
        for m in re.finditer(r"`(/usr/s?bin/[^`\n]* [^`\n]+)`", prose):
            quoted.append((m.group(1), prose[max(0, m.start() - 200) : m.start()]))
        self.assertTrue(quoted)
        atlas, resident = command_lines(ATLAS), render(RESIDENT)
        for line, lead in quoted:
            if "verbatim" in lead and "sudoers.d/atlas-resident" in lead:
                self.assertIn(line, resident, line)
            else:
                self.assertIn(line, atlas, line)
        self.assertTrue(any(ln.startswith("/usr/bin/sha256sum ^/etc/(crontab|") for ln, _ in quoted))

    def test_every_template_command_is_named_in_the_docs(self):
        lines = command_lines(ATLAS)
        names = [ln.split()[0].rsplit("/", 1)[-1] for ln in lines]
        self.assertEqual(names, ATLAS_COMMAND_BASENAMES)
        section = self.through_sudo()
        for name in sorted(set(names)):
            self.assertRegex(section, r"(?<![\w-])%s(?![\w-])" % re.escape(name), name)

    def test_resident_verbs_match_the_docs(self):
        m = re.search(r"atlas\[\.\]py \(([^)]*)\)\$", render(RESIDENT))
        code = [alt.split()[0] for alt in m.group(1).split("|")]
        doc = re.search(r"`atlas\.py ([a-z]+(?:\|[a-z]+)+)`", SEC).group(1).split("|")
        self.assertEqual(doc, code)


if __name__ == "__main__":
    unittest.main()
