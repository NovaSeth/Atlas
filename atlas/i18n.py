#!/usr/bin/env python3
"""Message catalog for every human-facing string (stdlib only).

Catalogs live in i18n/<lang>.json at the repository root: {"key": "template with {placeholders}"}.
The language comes from SENTINEL_LANG (default en). A key missing from the chosen catalog falls back
to English, and a key missing everywhere prints as the key itself, so a gap is visible, never silent.

    t("thresholds.disk", pct=95, limit=90)          from Python
    i18n.py <key> name=value ...                    from a shell (one message)
    i18n.py --dump                                  key NUL value NUL ... (bash loads the catalog once)
    i18n.py --clean N                               stdin to stdout as untrusted text (printable ASCII, N chars)

The module also holds the two helpers every sensor entrypoint shares: clean_text (untrusted text) and
crash_guard (D-AM-10: an uncaught exception is UNKNOWN, never a finding).
"""

import json
import os
import re
import sys
from pathlib import Path

CATALOG_DIR = Path(os.environ.get("ATLAS_I18N_DIR") or Path(__file__).resolve().parent.parent / "i18n")
DEFAULT_LANG = "en"
_cache = {}


def _load(lang):
    if lang not in _cache:
        try:
            data = json.loads((CATALOG_DIR / ("%s.json" % lang)).read_text(encoding="utf-8"))
            _cache[lang] = {k: v for k, v in data.items() if not k.startswith("_")}
        except (OSError, ValueError):
            _cache[lang] = {}
    return _cache[lang]


def lang():
    return (os.environ.get("SENTINEL_LANG") or DEFAULT_LANG).strip().lower() or DEFAULT_LANG


def catalog(language=None):
    merged = dict(_load(DEFAULT_LANG))
    merged.update(_load(language or lang()))
    return merged


_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")


def fill(template, values):
    """Replace {name} for each given name; other braces stay as they are (same rule as lib.sh).

    D-AM-10: ONE pass over the template. A value that itself contains `{other}` stays text; a sequential
    replace would expand it with the value of a later key (untrusted job text reaches here).
    """
    return _PLACEHOLDER.sub(lambda m: str(values[m.group(1)]) if m.group(1) in values else m.group(0), template)


_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[@-_]?")


def clean_text(text, limit):
    """Untrusted text as printable ASCII, whitespace collapsed, at most `limit` characters.

    Uses sentinel/untrusted.py next to the code; a code dir without it (a test copy) gets the same rule.
    """
    sentinel = str(Path(__file__).resolve().parent.parent / "sentinel")
    sys.path.insert(0, sentinel)
    try:
        from untrusted import clean
    except ImportError:
        return re.sub(r"[^\x20-\x7e]", "", " ".join(_ANSI.sub(" ", str(text)).split()))[:limit]
    finally:
        sys.path.remove(sentinel)
    return clean(text, limit)


def crash_guard(name, fn):
    """Run a sensor entrypoint. An uncaught exception becomes ONE stderr line and exit 2 (UNKNOWN).

    D-AM-10: Python exits 1 on a traceback, and exit 1 reads as "measured, findings" to the patrol.
    """
    try:
        return fn()
    except Exception as e:
        error = clean_text("%s: %s" % (type(e).__name__, e), 200)
        print(t("atlas.unknown_crash", sensor=name, error=error), file=sys.stderr)
        return 2


def t(key, **values):
    return fill(catalog().get(key, key), values)


def main(argv):
    if argv[:1] == ["--dump"]:
        out = sys.stdout.buffer
        for k, v in sorted(catalog().items()):
            out.write(k.encode() + b"\0" + v.encode("utf-8") + b"\0")
        return 0
    if argv[:1] == ["--clean"]:
        data = sys.stdin.buffer.read().decode("utf-8", "replace")
        sys.stdout.write(clean_text(data, int(argv[1]) if len(argv) > 1 else 300))
        return 0
    if not argv:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    values = dict(a.split("=", 1) for a in argv[1:] if "=" in a)
    sys.stdout.write(t(argv[0], **values))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
