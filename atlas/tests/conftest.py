"""Test-run guard: no test may hand a message to the host's real MTA.

With SENTINEL_SENDMAIL_CMD pointing at a missing binary, `mailfmt.send_mail` takes its documented fallback to the
plain `mail -s` command, which the tests stub through PATH. Tests that exercise sendmail set their own value.
It is set again before every test: some tests pop every SENTINEL_* variable when they finish.

Host isolation: a resident session inherits SENTINEL_ATLAS, RESIDENT_ENV and similar variables from its service unit.
At import time, before any test module is collected, every SENTINEL_*, ATLAS_* and RESIDENT_* variable is removed
from os.environ; the removed names (never the values) stay in REMOVED_HOST_VARS for tests/test_env_isolation.py.
"""

import os
from pathlib import Path

REMOVED_HOST_VARS = tuple(sorted(k for k in os.environ if k.startswith(("SENTINEL_", "ATLAS_", "RESIDENT_"))))
for _name in REMOVED_HOST_VARS:
    del os.environ[_name]

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _no_real_mta(monkeypatch):
    import os

    if not os.environ.get("SENTINEL_SENDMAIL_CMD"):
        monkeypatch.setenv("SENTINEL_SENDMAIL_CMD", "/nonexistent/atlas-test-sendmail")


# D-AM-10: no test may leave Atlas state in the code directory. A checkout that runs Atlas without
# SENTINEL_ATLAS keeps its live state there, so a stray events.jsonl or runtime/ is a test that wrote to it.
CODE_DIR = Path(__file__).resolve().parents[1]
STATE_NAMES = ("events.jsonl", "events.lock", "runtime")


def stray_paths(code_dir, before):
    """Paths of Atlas state under `code_dir` that are not in `before` (those existed when the run started)."""
    return [p for p in (Path(code_dir) / n for n in STATE_NAMES) if p.exists() and p not in before]


_AT_START = tuple(stray_paths(CODE_DIR, ()))


@pytest.fixture(scope="session", autouse=True)
def _no_state_in_code_dir():
    yield
    stray = stray_paths(CODE_DIR, _AT_START)
    assert not stray, "the test run wrote Atlas state into the code dir: %s" % [p.name for p in stray]
