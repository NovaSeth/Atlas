"""Untrusted-source classification, write destinations and the tainted read-only policy."""

import contextlib
import os
import re
import shlex

import tg_core
import tg_lexer
import tg_state


def path_source(path):
    """Fixed source code for a normalized absolute path, or None."""
    if tg_state.extra_path_source(path):
        return "extra-path"
    if path == "/var/log" or path.startswith("/var/log/"):
        if tg_core.LOCAL_ADMIN_LOGS.match(path):
            return None
        return "var-log"
    if path == tg_core.QUARANTINE_DIR or path.startswith(tg_core.QUARANTINE_DIR + "/"):
        return "quarantine"
    if any(path == m or path.startswith(m + "/") for m in tg_core.MAIL_SPOOLS):
        return "mail-spool"
    if path.startswith(tg_core.ATLAS_STATE + "/"):
        rest = path[len(tg_core.ATLAS_STATE) + 1 :]
        if rest.startswith("events.jsonl"):
            return "atlas-events"
        if rest == "drift.log":
            return "atlas-drift"
    return is_artifact(path)


def is_artifact(path):
    """'artifact', 'artifact-registry-full', 'registry-unreadable' or None."""
    if tg_state.registry_unreadable():
        return "registry-unreadable"  # D-AM-22: an unreadable registry is no empty one; any path may be a copy
    for a in tg_state.artifact_paths():
        if path == a or path.startswith(a.rstrip("/") + "/"):
            return "artifact"
    if tg_state._ARTIFACTS_FULL and any(path == r or path.startswith(r + "/") for r in tg_state.FULL_REGISTRY_ROOTS):
        return "artifact-registry-full"  # copies may exist that the registry could not record
    return None


def ancestor_source(path):
    """A directory that contains a source (e.g. Grep over /var or /)."""
    if path == "/":
        return "var-log"
    for root, code in (
        (
            ("/var/log", "var-log"),
            (tg_core.QUARANTINE_DIR, "quarantine"),
            (tg_core.ATLAS_STATE, "atlas-events"),
        )
        + tuple((m, "mail-spool") for m in tg_core.MAIL_SPOOLS)
        + tuple((r, "extra-path") for r in tg_state.config()["extra_untrusted_paths"])
    ):
        if root.startswith(path.rstrip("/") + "/"):
            return code
    return None


def candidate_paths(path, cwd):
    if not isinstance(path, str) or not path:
        return []
    if "\x00" in path:
        return []
    base = cwd if isinstance(cwd, str) and cwd.startswith("/") else "/"
    p = os.path.normpath(os.path.join(base, os.path.expanduser(path)))
    out = [p]
    try:
        r = os.path.realpath(p)
        if r != p:
            out.append(r)
    except (OSError, ValueError):
        pass
    return out


def file_tool_source(tool, ti, cwd):
    paths = []
    if tool == "Read":
        paths = [ti.get("file_path")]
    elif tool == "Grep":
        paths = [ti.get("path") or cwd]
    elif tool == "Glob":
        base = ti.get("path") or cwd
        pat = ti.get("pattern")
        paths = [base]
        if isinstance(pat, str):
            # the static prefix of the pattern, joined to the base
            static = re.split(r"[*?\[{]", pat, maxsplit=1)[0]
            paths.append(os.path.join(base, static) if isinstance(base, str) else static)
    for raw in paths:
        for p in candidate_paths(raw, cwd):
            src = path_source(p)
            if src:
                return src
            if tool in ("Grep", "Glob"):
                src = ancestor_source(p)
                if src:
                    return src
    return None


PROGRAM_SOURCES = {
    "journalctl": "journalctl",
    "curl": "curl",
    "wget": "wget",
    # D-AM-22 (AG-6): mail readers open the spool themselves (plain `mail` is only matched as the effective program)
    **dict.fromkeys(("mutt", "neomutt", "mailx", "s-nail", "bsd-mailx"), "mail-spool"),
}


# D-AM-22 (AG-6): a container tool followed anywhere later by one of these verbs prints logs (it fails closed on
# global options: `docker -H x logs`, `docker --context c container logs`)
CONTAINER_LOG_PROGRAMS = frozenset(
    {"docker", "podman", "nerdctl", "docker-compose", "podman-compose", "kubectl", "crictl", "ctr"}
)


# `docker cp c:/path dest` copies OUT of a container (fix r2): the source word has `name:` before the path
CONTAINER_CP_PROGRAMS = frozenset({"docker", "podman", "nerdctl"})


CONTAINER_LOG_VERBS = frozenset({"logs", "attach"})


SHELLS = frozenset({"bash", "sh", "dash", "zsh"})


PATH_EXEMPT_PROGRAMS = frozenset({"ls", "untrusted-export"})


ANCESTOR_EXEMPT = frozenset({"ls", "du", "df", "stat", "cd", "pwd"})


RAW_PATH_MARKERS = (
    (tg_core.Lazy(r"/var/log(?![\w.-])|/var/log/"), "var-log"),
    (tg_core.Lazy(re.escape(tg_core.QUARANTINE_DIR)), "quarantine"),
    (tg_core.Lazy(r"atlas-state/events\.jsonl|" + re.escape(tg_core.ATLAS_STATE) + r"/events\.jsonl"), "atlas-events"),
    (tg_core.Lazy(r"atlas-state/drift\.log|" + re.escape(tg_core.ATLAS_STATE) + r"/drift\.log"), "atlas-drift"),
    (
        tg_core.Lazy(r"/var/(?:spool/)?mail(?![\w.-])|" + re.escape(tg_core.MAIL_SPOOLS[2]) + r"(?![\w.-])"),
        "mail-spool",
    ),
)


RAW_PROGRAM_MARKERS = (
    (tg_core.Lazy(r"\bjournalctl\b"), "journalctl"),
    (tg_core.Lazy(r"\bcurl\b"), "curl"),
    (tg_core.Lazy(r"\bwget\b"), "wget"),
    (tg_core.Lazy(r"\bgh\s+(api|pr\s+view|issue\s+view)\b"), "gh"),
    (tg_core.Lazy(r"\bsystemctl\b[^;&|]*\bstatus\b"), "systemctl-status"),
    (tg_core.Lazy(r"\b(docker|podman|nerdctl|kubectl)(-compose)?\b[^;&|\n]*\b(logs|attach)\b"), "container-logs"),
    (tg_core.Lazy(r"\b(mutt|neomutt|mailx|s-nail|bsd-mailx)\b"), "mail-spool"),
)


def raw_bash_source(cmd):
    cmd = cmd.replace("\\\n", "")  # D-AM-22: bash joins backslash-newline; the markers see the joined text
    for root in tg_state.config()["extra_untrusted_paths"]:
        if root in cmd:
            return "extra-path"
    for rx, code in RAW_PROGRAM_MARKERS + RAW_PATH_MARKERS:
        if rx.search(cmd):
            if code == "var-log" and not _var_log_outside_local_logs(cmd):
                continue
            return code
    return None


def _var_log_outside_local_logs(cmd):
    for m in re.finditer(r"/var/log[^\s'\";|&<>()]*", cmd):
        if not tg_core.LOCAL_ADMIN_LOGS.match(os.path.normpath(m.group(0))):
            return True
    return False


def systemctl_status_tail(args):
    """`systemctl status` prints the unit's last journal lines (raw, attacker-controllable log text)
    unless the EFFECTIVE line count is 0: the last -n/--lines wins."""
    if "status" not in args:
        return False
    lines = "10"
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("--") and long_opt(a, ("lines",)):
            if "=" in a:
                lines = a.split("=", 1)[1]
            elif i + 1 < len(args):
                lines = args[i + 1]
                i += 1
        elif a.startswith("-") and not a.startswith("--") and "n" in a[1:]:
            rest = a[a.index("n", 1) + 1 :]
            if rest:
                lines = rest
            elif i + 1 < len(args):
                lines = args[i + 1]
                i += 1
        i += 1
    try:
        return int(lines) != 0
    except ValueError:
        return True


READERS = frozenset(
    {
        "cat",
        "head",
        "tail",
        "grep",
        "egrep",
        "fgrep",
        "zgrep",
        "zcat",
        "zless",
        "less",
        "more",
        "awk",
        "gawk",
        "sed",
        "sort",
        "uniq",
        "cut",
        "tr",
        "wc",
        "jq",
        "diff",
        "strings",
        "od",
        "xxd",
        "hexdump",
        "base64",
        "tac",
        "nl",
        "paste",
        "join",
        "comm",
        "column",
        "fold",
        "rev",
        "iconv",
        "file",
        "sha256sum",
        "md5sum",
        "cp",
        "mv",
        "tee",
        "dd",
        "rsync",
        "scp",
        "install",
        "python3",
        "perl",
        "vim",
        "view",
        "nano",
        "bat",
        "tar",
        "gzip",
        "gunzip",
        "xz",
        "unxz",
        "bzip2",
        "bunzip2",
    }
)


WRAPPERS = frozenset({"sudo", "doas", "env", "nice", "nohup", "timeout", "stdbuf", "ionice", "command", "exec", "time"})


# D-AM-12, D-AM-42: a per-wrapper table of the options that take a value and of the flags that take none. An option
# in neither table is UNKNOWN: it makes the wrapper chain inexact (see `chain_is_inexact`), so a wrong guess about
# where the wrapped program starts can no longer hide a copy. Short flags may be clustered (`sudo -nE`).
WRAPPER_VALUE_OPTS = {
    "sudo": frozenset({"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-R", "-T", "-a"}),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "-C", "-S", "-a", "-P"}),
    "nice": frozenset({"-n"}),
    "timeout": frozenset({"-k", "-s"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "ionice": frozenset({"-c", "-n", "-p", "-P", "-u"}),
    "exec": frozenset({"-a"}),
    "time": frozenset({"-f", "-o"}),
}
WRAPPER_FLAG_LETTERS = {
    "sudo": "AbBEeHiKklnPSsVv",
    "doas": "nsL",
    "env": "i0v",
    "nice": "0123456789",
    "timeout": "fpv",
    "ionice": "t",
    "command": "pvV",
    "exec": "cl",
    "time": "apvV",
}
WRAPPER_LONG_VALUE_OPTS = frozenset(
    {
        "--user",
        "--group",
        "--chdir",
        "--host",
        "--prompt",
        "--role",
        "--type",
        "--other-user",
        "--unset",
        "--signal",
        "--split-string",
        "--close-from",
        "--login-class",
        "--chroot",
        "--command-timeout",
        "--auth-type",
        "--argv0",
        "--block-signal",
        "--default-signal",
        "--ignore-signal",
        "--path",
        "--adjustment",
        "--kill-after",
        "--input",
        "--output",
        "--error",
        "--format",
        "--class",
        "--classdata",
        "--pid",
        "--pgid",
        "--uid",
    }
)
WRAPPER_LONG_FLAGS = {
    "sudo": (
        "--askpass --background --bell --edit --help --list --login --non-interactive --preserve-env "
        "--preserve-groups --remove-timestamp --reset-timestamp --set-home --shell --stdin --validate --version "
        "--no-update --stop-processing-args"
    ).split(),
    "doas": [],
    "env": "--ignore-environment --null --debug --help --version --list-signal-handling".split(),
    "nice": "--help --version".split(),
    "nohup": "--help --version".split(),
    "timeout": "--foreground --preserve-status --verbose --help --version".split(),
    "stdbuf": "--help --version".split(),
    "ionice": "--help --version --ignore".split(),
    "time": "--portability --append --verbose --quiet --help --version".split(),
}


GLOB_ROOTS = (
    ("/var/log", "var-log"),
    (tg_core.QUARANTINE_DIR, "quarantine"),
    (tg_core.ATLAS_STATE + "/events.jsonl*", "atlas-events"),
    (tg_core.ATLAS_STATE + "/drift.log", "atlas-drift"),
    *((m, "mail-spool") for m in tg_core.MAIL_SPOOLS),
)


WORDS_PER_SEGMENT_MAX = 64


def wrapper_option(wrapper, a):
    """(option, attached value, known) of the wrapper word `a`. `option` is the first value-taking option in it (the
    value is None when it is the next word), or None; `known` is False when a word of it is in no table of
    `wrapper`. A short cluster is read like getopt does: the first letter that takes a value ends the cluster
    (`-nD /x`, `-D/x`); a long option may be abbreviated (`--chd`)."""
    if a.startswith("--"):
        name, eq, val = a.partition("=")
        flags = WRAPPER_LONG_FLAGS.get(wrapper, ())
        if name in flags:
            return None, None, True  # an exact name wins over a longer option it abbreviates (`--login`)
        for full in sorted(WRAPPER_LONG_VALUE_OPTS):
            if name == full or (len(name) >= 4 and full.startswith(name)):  # D-AM-42: `--chd` is `--chdir`
                return full, (val if eq else None), True
        return None, None, any(len(name) >= 4 and f.startswith(name) for f in flags)
    value_opts = WRAPPER_VALUE_OPTS.get(wrapper, frozenset())
    letters = WRAPPER_FLAG_LETTERS.get(wrapper, "")
    for k in range(1, len(a)):
        if "-" + a[k] in value_opts:
            return "-" + a[k], (a[k + 1 :] or None), True
        if a[k] not in letters:
            return None, None, False
    return None, None, True


def effective_program(words, steps=None):
    """(index, basename) of the program after env assignments and wrappers such as sudo/timeout. `steps`, a
    list, receives (wrapper, option, value, end) for every value-taking wrapper option passed on the way (value
    None = missing, end = index after it) and (wrapper, "?", word, end) for an option in no table; wrapper_cwds,
    chain_is_inexact and env_split_lines read it (D-AM-42)."""
    i = 0
    while i < len(words):
        w = words[i]
        b = os.path.basename(w)
        if "=" in w and not w.startswith("-") and "/" not in w.split("=", 1)[0]:
            i += 1
            continue
        if b in WRAPPERS:
            i += 1
            while i < len(words) and words[i].startswith("-"):
                if words[i] == "--":
                    i += 1
                    break
                opt, val, known = wrapper_option(b, words[i])
                i += 1
                if opt is not None and val is None and i < len(words):
                    val = words[i]  # the value is the next word
                    i += 1
                if steps is not None:
                    if opt is not None:
                        steps.append((b, opt, val, i))
                    elif not known:
                        steps.append((b, "?", words[i - 1], i))
            if b == "timeout" and i < len(words):
                i += 1  # duration
            continue
        return i, b
    return None, None


def has_glob(word):
    return any(c in word.raw_unquoted() for c in "*?[")


def has_brace_expansion(word):
    u = word.raw_unquoted()
    return "{" in u and ("," in u or ".." in u)


def glob_source(pattern, cwd, prog):
    """Finding 7: a glob counts by the files Bash will open. A pattern that can reach a source root
    taints even if nothing matches now; existing matches (symlinks, artifacts) are checked too."""
    import fnmatch

    base = cwd if isinstance(cwd, str) and cwd.startswith("/") else "/"
    pat = os.path.normpath(os.path.join(base, os.path.expanduser(pattern)))
    parts = pat.strip("/").split("/")
    for root, code in GLOB_ROOTS + tuple((r, "extra-path") for r in tg_state.config()["extra_untrusted_paths"]):
        rparts = root.strip("/").split("/")
        k = min(len(parts), len(rparts))
        if k < len(rparts) and prog in ANCESTOR_EXEMPT:
            continue
        if all(fnmatch.fnmatchcase(rparts[i], parts[i]) or fnmatch.fnmatchcase(parts[i], rparts[i]) for i in range(k)):
            return code
    import glob
    import itertools

    for m in itertools.islice(glob.iglob(pat), 200):
        for p in candidate_paths(m, cwd):
            src = path_source(p)
            if src:
                return src
    return None


DATA_PROGRAMS = frozenset({"echo", "printf", "cat", "tee"})


ARG_DATA_PROGRAMS = frozenset({"echo", "printf"})


PIPES = frozenset({"|", "|&"})


REDIRECT_OPS = frozenset(
    {">", ">>", "1>", "2>", "1>>", "2>>", "&>", "&>>", ">|", "<", "0<", ">&", "1>&", "2>&", "<&", "<>"}
)


def _code_runs_in(cmd):
    """Command or process substitution anywhere in the command: text may be executed or expanded."""
    return any(m in cmd for m in ("$(", "`", "<(", ">("))


def _flatten_substitutions(text):
    """Turn the insides of command/process substitutions into commands of their own."""
    for marker in ("$(", "`", "<(", ">(", ")"):
        text = text.replace(marker, " ; ")
    return text


def _dest_ok(path):
    """R5: a write destination that cannot be executed implicitly: a .md/.txt file that is not a symlink, has
    no execute bit and is not under .git or .claude (checked on the path and on its resolved parent)."""
    if not path.endswith((".md", ".txt")) or os.path.islink(path):
        return False
    real = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
    for p in (path, real):
        if any(c in (".git", ".claude") for c in p.split("/")):
            return False
    try:
        if os.stat(path).st_mode & 0o111:
            return False
    except FileNotFoundError:
        pass
    except OSError:
        return False
    return True


def _dests_blocked(toks, cwd):
    """True when some write destination of the command fails _dest_ok (redirect targets, tee operands)."""
    for seg in tg_lexer.segments(toks):
        words = [v.text() for k, v in seg if k == "w"][:WORDS_PER_SEGMENT_MAX]
        pi, prog = effective_program(words)
        if pi is None:
            continue
        if any(not _dest_ok(d) for d in _seg_write_dests(seg, prog, words, pi, cwd)):
            return True
    return False


def _is_data_segment(seg, sep, prog, cmd_flat, has_dest=True):
    """Text that a simple command only writes: here-document bodies and here-strings of echo/printf/cat/tee
    and the arguments of echo/printf, when the output goes to a file or to nothing."""
    if prog not in DATA_PROGRAMS or cmd_flat or sep in PIPES:
        return False
    if prog in ("cat", "tee") and not has_dest:
        return False  # stdout of cat/tee is shown to the model: classify the text as base does
    return not any(k == "op" and v in ("(", ")") for k, v in seg)


def _seg_words(seg):
    """(Word, kind) for each word of a segment: 'redirect' after a redirect operator, 'herestring' after <<<,
    else 'arg'."""
    out, prev = [], None
    for k, v in seg:
        if k == "w":
            kind = "redirect" if prev in REDIRECT_OPS else "herestring" if prev == "<<<" else "arg"
            out.append((v, kind))
            prev = None
        else:
            prev = v
    return out


OVERRIDE_WORDS = frozenset(
    {"alias", "unalias", "shopt", "enable", "eval", "builtin", "exec", "hash", "command", "function", "source", "."}
)


INTERPRETER = tg_core.Lazy(r"^(python[0-9.]*|perl|ruby|node|php|awk|gawk|sed)$")


def _redefines(toks):
    """The command defines or changes what a command name means (function, alias, eval, ...): the data
    exemption cannot trust that echo is echo."""
    prev = None
    for kind, v in toks:
        if kind == "w":
            if v.text() in OVERRIDE_WORDS:
                return True
        elif v == ")" and prev == "(":
            return True  # name() { ...; }
        prev = v if kind == "op" else None
    return False


ALLOWED_PROGRAMS = frozenset({"cat", "echo", "printf", "tee", "true", ":", "git"})  # R1: the data exemption


READ_PROGRAMS = frozenset(
    {"cat", "grep", "head", "tail", "less", "wc", "ls", "stat", "file", "diff", "sha256sum", "git"}
)  # R2: commands that only read a latent script


GIT_R1 = frozenset({"add", "commit", "status", "diff", "log"})


GIT_R2 = frozenset({"status", "diff", "log", "show", "add", "commit"})


def _git_ok(words, subs):
    """git [-C <dir>]... <subcommand> with a subcommand from `subs`; no other option before it."""
    i = 1
    while i < len(words) and words[i] == "-C" and i + 1 < len(words):
        i += 2
    return i < len(words) and words[i] in subs


def _only_programs(toks, allowed, subs):
    """True if the first (unquoted) word of EVERY simple command is in `allowed`: no wrapper, no
    assignment, no path. An empty segment (redirection only, blank line) is fine."""
    for seg in tg_lexer.segments(toks):
        words = [v.text() for k, v in seg if k == "w"][:WORDS_PER_SEGMENT_MAX]
        if not words:
            continue
        if any(k == "op" and v in ("(", ")") for k, v in seg):
            return False
        first = words[0]
        if first not in allowed:
            return False
        if first == "git" and not _git_ok(words, subs):
            return False
    return True


def _mentions_latent(cmd, toks, cwd):
    """A latent script named in the command: raw text, an unquoted word (or part of one), or a word
    resolved against cwd."""
    paths = tg_state.latent_paths()
    if not paths:
        return False
    if any(p in cmd for p in paths):
        return True
    known = set(paths)
    for kind, v in toks or ():
        if kind == "w":
            t = v.text()
            if any(p in t for p in paths) or any(c in known for c in candidate_paths(t, cwd)):
                return True
    return False


def _seg_write_dests(seg, prog, words, pi, cwd):
    """Absolute paths a data segment writes: output redirections and tee operands."""
    out = []
    for i, (kind, v) in enumerate(seg):
        if kind == "op" and v in WRITE_REDIRECTS and i + 1 < len(seg) and seg[i + 1][0] == "w":
            t = seg[i + 1][1].text()
            if t != "/dev/null":
                out.append(_abs(t, cwd))
    if prog == "tee":
        out += [_abs(a, cwd) for a in positionals(words[pi + 1 :]) if a != "-"]
    return out


def bash_source(cmd, cwd, depth=0, latent=None):
    """Best-effort classification of an honest command (the model is trusted before taint).
    `latent`: a list that receives the destinations of exempted data text containing a source marker.
    R2: a command that names a latent script and contains an executing word runs it (reading it does not taint)."""
    if tg_state.registry_unreadable(latent=True):
        return "registry-unreadable"  # D-AM-22: scripts written from data may exist that we cannot see
    try:
        toks = tg_lexer.tokenize(cmd)
    except tg_core.ParseError:
        toks = None
    if _mentions_latent(cmd, toks, cwd):
        # R2: only plain readers may name a latent script
        if toks is None or _code_runs_in(cmd) or not _only_programs(toks, READ_PROGRAMS, GIT_R2):
            return "latent"
    found = []
    # The write-text data exemption is OFF by default; set TAINT_WRITE_TEXT_EXEMPTION=1 to enable it
    src = _classify(cmd, cwd, depth, found, os.environ.get("TAINT_WRITE_TEXT_EXEMPTION") == "1")
    if latent is not None:
        latent.extend(d for d, _ in found)
    return src


# D-AM-22 (AG-10b): `cd` is followed. A command carries a SET of directories it may be in (the old ones stay, so
# subshells, pipes and `||` branches need no modelling): relative words resolve against every member. A `cd` that
# cannot be resolved adds UNKNOWN_CWD; the set is capped, beyond the cap it adds UNKNOWN_CWD too. CDPATH is ignored.
UNKNOWN_CWD = "?"


CWD_SET_MAX = 16


CD_PROGRAMS = frozenset({"cd", "pushd", "popd"})


CD_OPTIONS = frozenset({"-L", "-P", "-e", "-@", "--"})


CD_UNRESOLVED = tg_core.Lazy(r"[$`*?\[{}()<>|;&\\'\"!]")


def cd_targets(words, pi, cwds):
    """Directories a `cd`/`pushd` at words[pi] may leave the shell in, as new members of the set. One literal
    plain word (`~` and `~/x` expanded, relative ones resolved against every member); no argument = HOME for
    `cd`; `-`, `popd`, an expanding word, a glob, an unknown option or several arguments = UNKNOWN_CWD."""
    prog = os.path.basename(words[pi])
    args = words[pi + 1 :]
    k = 0
    while k < len(args) and args[k] in CD_OPTIONS:
        k += 1
    rest = args[k:]
    unknown = (UNKNOWN_CWD,)
    if prog == "popd" or len(rest) > 1:
        return unknown
    if not rest:
        return (tg_core.HOME,) if prog == "cd" else unknown
    arg = rest[0]
    if not arg:
        return ()
    if arg[0] in "-+" or CD_UNRESOLVED.search(arg):
        return unknown
    p = os.path.expanduser(arg)
    if p.startswith("/"):
        return (os.path.normpath(p),)
    out = []
    for c in cwds:
        if c == UNKNOWN_CWD:
            d = UNKNOWN_CWD
        else:
            d = os.path.normpath(os.path.join(c if isinstance(c, str) and c.startswith("/") else "/", p))
        if d not in out:
            out.append(d)
    return tuple(out)


def _merge_cwds(cwds, new):
    out = list(cwds)
    for d in new:
        if d in out:
            continue
        if d != UNKNOWN_CWD and sum(1 for x in out if x != UNKNOWN_CWD) >= CWD_SET_MAX:
            d = UNKNOWN_CWD  # past the cap the set stops being exact
            if d in out:
                continue
        out.append(d)
    return tuple(out)


# D-AM-42: wrappers that change the directory of the program they run. `env -C`/`--chdir` and `sudo -D`/`--chdir`
# are modelled exactly, in execution order, for every member of the incoming set. The same option of another
# wrapper (`doas -C FILE`, `sudo -C N`) is not a directory, but its value stays a candidate directory as at the base,
# so the path it names is still judged as a source. An option in no table, or a program that changes root,
# namespace or directory itself (CHAIN_RUNNERS, `sudo -R`) makes the chain inexact: UNKNOWN_CWD, and a copy-like
# word after it is unresolved (chain_is_inexact).
CHDIR_WRAPPER_OPTS = {"env": "-C", "sudo": "-D"}


CHAIN_RUNNERS = frozenset(
    {
        "chroot",
        "nsenter",
        "unshare",
        "systemd-run",
        "run0",
        "bwrap",
        "runuser",
        "su",
        "sg",
        "setsid",
        "flock",
        "eatmydata",
        "strace",
        "ltrace",
        "busybox",
        "pkexec",
        "firejail",
        "proot",
        "fakeroot",
        "unbuffer",
        "chrt",
        "taskset",
        "numactl",
        "setpriv",
        "watch",
        "xargs",
        "parallel",
        "runcon",
        "capsh",
        "setarch",
        "chpst",
    }
)


def _chdir_step(wrapper, opt, val, cwds):
    """The set after one wrapper option, or None when the option does not change the directory."""
    if opt == "?":
        return _merge_cwds(cwds, (UNKNOWN_CWD,))
    if opt not in ("-C", "-D", "--chdir"):
        return None
    if not val or val[0] in "-+" or CD_UNRESOLVED.search(val):
        return _merge_cwds(cwds, (UNKNOWN_CWD,))  # missing, expanding or odd value
    return _merge_cwds(cwds, cd_targets(["cd", val], 0, cwds))


def _program_changes_directory(prog, args):
    """True for a program that runs its command in another directory in a way we do not resolve (D-AM-42)."""
    if prog == "chroot":
        return True
    if prog in ("nsenter", "unshare"):
        return any(a.startswith("--wd") or (short_cluster(a, "w")) for a in args)
    if prog == "systemd-run":
        return any(a.startswith("--working") or "WorkingDirectory" in a for a in args)
    if prog in ("su", "runuser"):
        return any(a == "-" or a == "--login" or short_cluster(a, "l") for a in args)
    if prog in ("bwrap", "start-stop-daemon"):
        return any(a.startswith("--chdir") or a == "-d" for a in args)
    return False


def wrapper_cwds(words, pi, cwds):
    """D-AM-22, D-AM-42: the directories the program at words[pi] may run in: the segment's set plus every
    `env -C DIR` / `sudo -D DIR` (and `--chdir`) before it, a relative DIR against the result of the one before.
    It applies to the wrapped program's arguments only, never to a redirection of the segment."""
    cwds = tuple(cwds)
    steps = []
    effective_program(words, steps)
    for wrapper, opt, val, _ in steps:
        nxt = _chdir_step(wrapper, opt, val, cwds)
        if nxt is not None:
            cwds = nxt
    if pi is not None and _program_changes_directory(os.path.basename(words[pi]), words[pi + 1 :]):
        cwds = _merge_cwds(cwds, (UNKNOWN_CWD,))
    chdir = any(w == "sudo" and o in ("-D", "--chdir") for w, o, _, _ in steps)  # an explicit directory wins
    for i in range(0 if chdir else (pi or 0)):
        if os.path.basename(words[i]) == "sudo" and _sudo_shell_mode(words, i)[2]:
            cwds = _merge_cwds(cwds, (UNKNOWN_CWD,))  # D-AM-47: a login shell starts in the target user's home
    return cwds


def chain_changes_root(steps, prog):
    """D-AM-42: the wrapped program does not see the host's paths: `sudo -R DIR`, or a runner such as `chroot`,
    `nsenter` or `flock` (it may change root or namespace): its destinations are unresolved."""
    return prog in CHAIN_RUNNERS or any(w == "sudo" and o in ("-R", "--chroot") for w, o, _, _ in steps)


def chain_is_inexact(steps, prog):
    """D-AM-42: the effective program of a segment cannot be determined exactly: an option of a wrapper is in no
    table, or the root may change (chain_changes_root)."""
    return chain_changes_root(steps, prog) or any(o == "?" for _, o, _, _ in steps)


def _shell_word(w):
    return w if re.fullmatch(r"[\w@%+=:,./~-]+", w) else shlex.quote(w)


# D-AM-42 (fix r2): GNU env splits its string with its own rules (backslash escapes, quotes, `$VAR`, `#` comments).
# The gate does not model them: a string that holds one of these characters is judged as unknown executed text.
_ENV_SPLIT_SPECIAL = re.compile(r"[\\$'\"#`]")


def _env_split_steps(words):
    steps = []
    effective_program(words, steps)
    return [
        (val, end) for wrapper, opt, val, end in steps if wrapper == "env" and opt in ("-S", "--split-string") and val
    ]


def env_split_lines(words):
    """D-AM-42: `env -S STRING [words]` (also `-iS`, `--split-string=STRING`) runs STRING, split into words, as a
    command: the command lines `env STRING words` to classify like a `sh -c` string. A string with GNU
    split-string syntax is not modelled (env_split_unmodelled)."""
    return [
        " ".join(["env", val] + [_shell_word(x) for x in words[end:]])
        for val, end in _env_split_steps(words)
        if not _ENV_SPLIT_SPECIAL.search(val)
    ]


def env_split_unmodelled(words):
    """D-AM-42 (fix r2): the `env -S` strings the gate cannot split like GNU env does."""
    return [val for val, _ in _env_split_steps(words) if _ENV_SPLIT_SPECIAL.search(val)]


def _heredoc_source(wobjs, cwds, depth, latent, exempt_ok):
    for w in wobjs:
        if w.heredoc:  # executed or interpreted text (shells, interpreters, pipes): classify as commands
            src = _classify(w.heredoc, cwds, depth, latent, exempt_ok)
            if src:
                return src
            if _code_runs_in(w.heredoc):  # substitutions in the body run (unquoted delimiter)
                src = _classify(_flatten_substitutions(w.heredoc), cwds, depth, latent, exempt_ok)
                if src:
                    return src
    return None


def _classify(cmd, cwd, depth, latent, exempt_ok):
    """`cwd` is a directory or a tuple of the directories the command may already be in (nested commands)."""
    cwds = cwd if isinstance(cwd, tuple) else (cwd,)
    cwd = cwds[0]
    try:
        toks = tg_lexer.tokenize(cmd)
    except tg_core.ParseError:
        return raw_bash_source(cmd)
    cmd_flat = (
        _code_runs_in(cmd)
        or _redefines(toks)
        or not _only_programs(toks, ALLOWED_PROGRAMS, GIT_R1)
        or _dests_blocked(toks, cwd)
        or not exempt_ok
    )  # R1, R5
    seg_list = list(tg_lexer.segments_with_sep(toks))
    # S-F3 (D-AM-12): the name-argument exemption needs ONE simple command with no code-running construct
    simple = len(seg_list) == 1 and not _code_runs_in(cmd) and "\n" not in cmd
    for seg, sep in seg_list:
        all_pairs = _seg_words(seg)
        pairs = all_pairs[:WORDS_PER_SEGMENT_MAX]
        wobjs = [w for w, _ in pairs]
        if not wobjs:
            continue
        # D-AM-14: the exemption needs every word literal (single quotes are data) and none cut off by the limit
        plain = simple and len(all_pairs) <= WORDS_PER_SEGMENT_MAX and all(_plain_word(w) for w in wobjs)
        words = [w.text() for w in wobjs]
        pi, prog = effective_program(words)
        data_seg = _is_data_segment(
            seg, sep, prog, cmd_flat, bool(_seg_write_dests(seg, prog, words, pi, cwd)) if pi is not None else False
        )
        data_seg, text_only = _data_words(pairs, words, pi, prog, seg, cwd, data_seg, latent)
        if not data_seg:
            src = _heredoc_source(wobjs, cwds, depth, latent, exempt_ok)
            if src:
                return src
        if prog == "untrusted-export":
            continue
        src = _segment_source(
            words, wobjs, pi, prog, text_only, wrapper_cwds(words, pi, cwds), depth, latent, exempt_ok, plain
        )
        if src:
            return src
        if prog in CD_PROGRAMS:
            cwds = _merge_cwds(cwds, cd_targets(words, pi, cwds))
    return _backtick_source(cmd, cwds, depth, latent, exempt_ok)


def _backtick_source(cmd, cwds, depth, latent, exempt_ok):
    """D-AM-47: an executable backtick body is a command like the body of `$( )`."""
    for body in tg_lexer.backtick_bodies(cmd) if "`" in cmd else ():
        src = _classify(body, cwds, depth, latent, exempt_ok)
        if src:
            return src
    return None


def _data_words(pairs, words, pi, prog, seg, cwd, data_seg, latent):
    text_only = set()
    if data_seg:
        for idx, (w, kind) in enumerate(pairs):
            if idx <= (pi or 0):
                continue
            if w.heredoc is not None or kind == "herestring" or (prog in ARG_DATA_PROGRAMS and kind == "arg"):
                text_only.add(idx)
        texts = [pairs[i][0].heredoc if pairs[i][0].heredoc is not None else words[i] for i in text_only]
        marker = next((m for m in (raw_bash_source(t) for t in texts) if m), None)
        if marker:
            dests = _seg_write_dests(seg, prog, words, pi, cwd)
            if dests and tg_state.latent_full():
                data_seg, text_only = False, set()  # cannot remember the script: classify as today
            else:
                latent.extend((d, marker) for d in dests)
    return data_seg, text_only


# D-AM-12 (supersedes D-AM-6): every word of a command is a candidate program (a wrapper, `find -exec`, `ssh host cmd`
# or any unlisted runner can start it), EXCEPT when the effective program takes only names, never programs to run.
# Shell keywords may precede it (`if curl x; then`); they are skipped to find the program.
SHELL_KEYWORDS = frozenset({"if", "then", "elif", "else", "do", "while", "until", "!", "{", "(", "time"})

# Name-argument programs (D-AM-14): name -> (data-only subcommands or None, data-only options or ALL). The exemption
# holds only when the first non-option word is a listed subcommand and EVERY option word is listed: an unlisted option
# (`dpkg --pre-invoke CMD`, `apt -o Key=CMD`) can run a program, so then every word is scanned. apt-get and apt-mark
# are not listed (no read-only form worth the risk). The remaining arguments are names or paths (path rules apply).
ALL = "ALL"  # every option of the program takes data only
_DATA_FILES = (None, ALL)
_WHATIS = (None, frozenset("-b -m -s -u -B -M -S -f -l".split()))
NAME_ARG_TABLE = {
    "dpkg": (
        None,
        frozenset(
            "-s --status -l --list -L --listfiles -S --search -p --print-avail -I --info -c --contents -V --verify".split()
        ),
    ),
    "dpkg-query": (
        None,
        frozenset(
            "-W --show -l --list -s --status -L --listfiles -S --search -f --showformat -p --print-avail".split()
        ),
    ),
    "apt": (
        frozenset("list show policy search depends rdepends".split()),
        frozenset("--installed --upgradable --all-versions -a --names-only -n".split()),
    ),
    "apt-cache": (
        frozenset("policy show search madison showpkg depends rdepends pkgnames".split()),
        frozenset("--names-only -n --full -f".split()),
    ),
    "which": (None, frozenset({"-a", "-s", "--skip-alias"})),
    "type": (None, frozenset({"-a", "-t", "-p", "-P"})),
    "whatis": _WHATIS,
    "whereis": _WHATIS,
    "apropos": _WHATIS,
    "systemctl": (
        frozenset("status show is-active is-failed cat list-units list-timers list-unit-files".split()),
        frozenset("--no-pager --lines -n --value -p --property --all -a --type -t --state --full -l".split()),
    ),
    **dict.fromkeys(
        "grep egrep fgrep ls stat file md5sum sha1sum sha256sum sha512sum cat head tail wc".split(), _DATA_FILES
    ),
}


def _option_ok(word, opts):
    """`--long[=value]` must be listed exactly (no abbreviation: `--stat` could mean `--status-logger`); `-abc` must
    list each letter, so an attached value (`-n0`, `-pX`) is not parsed and fails closed."""
    if opts is ALL or word in ("-", "--"):
        return True
    if word.startswith("--"):
        return word.split("=", 1)[0] in opts
    return all("-" + ch in opts for ch in word[1:])


def name_arg_exempt(prog, args):
    """True when `prog args` only reads names (D-AM-14: data-only options, data-only subcommand)."""
    entry = NAME_ARG_TABLE.get(prog)
    if entry is None:
        return False
    subs, opts = entry
    if not all(_option_ok(a, opts) for a in args if a.startswith("-")):
        return False
    return subs is None or next((a for a in args if not a.startswith("-")), None) in subs


def _plain_word(wobj):
    """A word that cannot run code or name a program: no expansion, substitution, redirection or separator outside
    single quotes (single-quoted text reaches the program as a literal: `dpkg-query -f '${Version}'`)."""
    return not wobj.expands and wobj.heredoc is None and not any(c in wobj.raw_unquoted() for c in "$`(<>|;&\n")


# D-AM-14: option values dpkg and apt run as a command line (`sh -c`): each is classified as a command of its own.
# dpkg matches long options exactly; apt's `-o`/`--option` takes `Key=Value` (any key: fails closed).
DPKG_COMMAND_OPTS = frozenset({"--pre-invoke", "--post-invoke", "--status-logger"})
APT_PROGRAMS = frozenset({"apt", "apt-get", "apt-cache", "apt-mark", "aptitude"})


def command_option_values(prog, args):
    """`dpkg --pre-invoke CMD`, `--post-invoke=CMD`, `--status-logger CMD`; apt `-o Key=CMD`, `-oKey=CMD`,
    `--option Key=CMD`, `--option=Key=CMD`."""
    out = []
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        name, eq, val = a.partition("=")
        if prog == "dpkg" and name in DPKG_COMMAND_OPTS:
            out.append(val if eq else nxt)
        elif prog in APT_PROGRAMS and long_opt(a, ("option",)):
            out.append((val if eq else nxt).partition("=")[2])
        elif prog in APT_PROGRAMS and short_cluster(a, "o"):
            rest = a[a.index("o", 1) + 1 :]
            out.append((rest or nxt).partition("=")[2])
    return [v for v in out if v]


# Programs with a file-list option (their data comes from files the gate never sees).
FILES_FROM_PROGRAMS = frozenset(
    {
        "tar",
        "rsync",
        "cpio",
        "du",
        "sort",
        "wc",
        "md5sum",
        "sha1sum",
        "sha224sum",
        "sha256sum",
        "sha384sum",
        "sha512sum",
        "b2sum",
        "cksum",
    }
)


def _files_from_opt(arg, prog):
    """--files-from / --files0-from (or an abbreviation of 5+ letters) and tar's -T; never `--file`."""
    if arg.startswith("--"):
        name = arg[2:].split("=", 1)[0]
        return len(name) >= 5 and long_opt(arg, ("files0-from", "files-from"))
    return prog == "tar" and short_cluster(arg, "T")


def _program_index(words, pi, prog):
    """(index, name) of the program after shell keywords (`if curl x; then`), or (None, None)."""
    if pi is None:
        return None, None
    while prog in SHELL_KEYWORDS:
        k, prog = effective_program(words[pi + 1 :])
        if k is None:
            return None, None
        pi += 1 + k
    return pi, prog


def _candidate_indexes(words, pi, prog, simple=False):
    """Indexes of words that can be the program run: all of them, except for a name-argument program,
    where only the program itself is matched."""
    pi, prog = _program_index(words, pi, prog)
    if pi is None:
        return []
    if simple and name_arg_exempt(prog, words[pi + 1 :]):
        return [pi]
    return list(range(len(words)))


def _mail_container_source(words, idx, b, eff):
    """D-AM-22 (AG-6): `mail` as the effective program only (a common word); container tools with a log verb."""
    if b == "mail" and idx == eff:
        return "mail-spool"
    if b in CONTAINER_LOG_PROGRAMS and any(w in CONTAINER_LOG_VERBS for w in words[idx + 1 :]):
        return "container-logs"
    if b in CONTAINER_CP_PROGRAMS and _copies_out_of_container(words[idx + 1 :]):
        return "container-logs"  # D-AM-42: its destination is recorded by _container_cp_targets
    return None


# D-AM-42: `docker|podman|nerdctl [container|compose] cp [flags] SRC DEST`. The flags known to take no value; `--index N`
# (compose) takes one. Any other option, a global option before `cp` or a count of operands other than two is a form
# the gate does not parse: the copy is still a source, its destination is unresolved (denied).
CONTAINER_CP_FLAGS = frozenset(
    {"-a", "--archive", "-L", "--follow-link", "-q", "--quiet", "--overwrite", "--all", "--dry-run"}
)


def _container_cp_operands(args):
    """(operands, parsed) of the words after the program, for the first `cp`; (None, False) without one."""
    if "cp" not in args:
        return None, False
    k = args.index("cp")
    parsed = args[:k] in ([], ["container"], ["compose"])
    operands, rest, skip = [], False, False
    for a in args[k + 1 :]:
        if skip:
            skip = False
        elif rest or not a.startswith("-") or a == "-":
            operands.append(a)
        elif a == "--":
            rest = True
        elif a == "--index":
            skip = True
        elif not (a in CONTAINER_CP_FLAGS or a.startswith("--index=")):
            parsed = False
    return operands, parsed and not skip and len(operands) == 2


def _is_container_ref(word):
    return word.find(":") > 0 and not word.startswith(("/", "."))


def _copies_out_of_container(args):
    operands, _ = _container_cp_operands(args)
    return bool(operands) and _is_container_ref(operands[0])


STREAM_DEST = "\0stream"


STDOUT_PATH = tg_core.Lazy(r"^/(dev/(stdout|fd/\d+)|proc/[^/]+/fd/\d+)$")


def _container_cp_targets(args, cwd):
    """Host destinations of a copy out of a container (call only when _copies_out_of_container); UNKNOWN_CWD
    stands for a destination that cannot be recorded (D-AM-42)."""
    operands, parsed = _container_cp_operands(args)
    if not parsed:
        return [UNKNOWN_CWD]
    src, dest = operands
    if dest == "-" or STDOUT_PATH.match(dest):
        return [STREAM_DEST]  # a tar stream on stdout: _segment_targets decides (a plain redirect, no pipe)
    if not dest or CD_UNRESOLVED.search(dest) or _is_container_ref(dest):
        return [UNKNOWN_CWD]
    path = _abs(dest, cwd)
    if path == UNKNOWN_CWD:
        return [UNKNOWN_CWD]
    leaf = os.path.basename(src.split(":", 1)[1].rstrip("/"))
    if not leaf or leaf == ".":
        return [path]  # the contents of a directory: names unknown, the directory is the artifact
    if dest.endswith("/") or os.path.isdir(path):
        return [os.path.join(path, leaf)]
    return [path]  # (a directory made earlier on the same line is covered: a registered path covers what is under it)


# D-AM-12: programs that run a command given as ONE word (`script -c 'curl x'`, `su -c`, `ssh host 'cmd'`):
# every later word with a blank in it is classified as a command line of its own.
RUN_STRING_PROGRAMS = frozenset(
    {"man", "script", "su", "runuser", "sg", "watch", "ssh", "eval", "at", "screen", "tmux", "parallel"}
)


def _sudo_shell_mode(words, i):
    """D-AM-47: (index of the first word after the options, shell, login) for the `sudo`/`doas` word at words[i].
    `-s`/`--shell` and `-i`/`--login` (also in a cluster, `-is`, `-iu root`) run the command through the shell of the
    target user: the words after the options are one command line, and a login shell starts in the user's home."""
    wrapper = os.path.basename(words[i])
    value_opts = WRAPPER_VALUE_OPTS.get(wrapper, frozenset())
    shell = login = False
    j = i + 1
    while j < len(words) and words[j].startswith("-"):
        a = words[j]
        j += 1
        if a == "--":
            break
        if a.startswith("--"):
            name = a.split("=", 1)[0]
            if name == "--shell" or (len(name) >= 4 and "--shell".startswith(name)):
                shell = True
            elif name == "--login" or (len(name) >= 4 and "--login".startswith(name)):
                shell = login = True
        else:
            for ch in a[1:]:
                if "-" + ch in value_opts:
                    break
                if ch == "s" or (ch == "i" and wrapper == "sudo"):
                    shell = True
                    login = login or ch == "i"
        opt, val, _ = wrapper_option(wrapper, a)
        if opt is not None and val is None:
            j += 1  # the value is the next word
    return j, shell, login


def _flock_string(args):
    """The command line `flock ... -c STRING` / `--command STRING` runs through the shell, or None."""
    for k, a in enumerate(args):
        if a.startswith("--command="):
            return a.split("=", 1)[1]
        if a == "--command" or (a.startswith("-") and not a.startswith("--") and a.endswith("c")):
            return args[k + 1] if k + 1 < len(args) else None
    return None


def _run_string_lines(words):
    """D-AM-47: command lines that a wrapper takes as one string and hands to a shell: `sudo -s`/`-i` (the words after
    the options) and `flock -c`. `bash -c`, `su -c`, `ssh host '...'` are read by SHELLS and RUN_STRING_PROGRAMS."""
    lines = []
    for i, w in enumerate(words):
        b = os.path.basename(w)
        if b in ("sudo", "doas"):
            j, shell, _ = _sudo_shell_mode(words, i)
            if shell and j < len(words):
                lines.append(" ".join(words[j:]))
        elif b == "flock":
            line = _flock_string(words[i + 1 :])
            if line:
                lines.append(line)
    return lines


def _shell_command_string(rest):
    """The word a shell runs after its options (C-F1): `-c` alone or the last letter of a cluster (`-lc`, `-ec`),
    `-o <option>` takes a value. Fails closed: a bare `-c` anywhere still counts."""
    has_c = False
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            i += 1
            break
        if len(a) < 2 or a[0] not in "-+":
            break
        letters = a[1:]
        if a[0] == "-" and not a.startswith("--") and letters.isalpha():
            has_c = has_c or "c" in letters
            i += 2 if letters.endswith("o") else 1
        elif a in ("--rcfile", "--init-file"):
            i += 2
        elif a[0] == "+" and letters.isalpha():
            i += 2 if letters.endswith("o") else 1
        else:
            i += 1
    if has_c and i < len(rest):
        return rest[i]
    if "-c" in rest:
        k = rest.index("-c")
        return rest[k + 1] if k + 1 < len(rest) else None
    return None


def _program_source(words, text_only, cwd, depth, latent, exempt_ok, pi=None, prog=None, simple=False):
    eff = _program_index(words, pi, prog)[0]
    for idx in _candidate_indexes(words, pi, prog, simple):
        if idx in text_only:
            continue
        w = words[idx]
        b = os.path.basename(w)
        if b in PROGRAM_SOURCES:
            return PROGRAM_SOURCES[b]
        src = _mail_container_source(words, idx, b, eff)
        if src:
            return src
        if b == "systemctl" and systemctl_status_tail(words[idx + 1 :]):
            return "systemctl-status"
        if b == "gh" and len(words) > idx + 1:
            rest = words[idx + 1 : idx + 3]
            if rest[0] == "api" or (rest[0] in ("pr", "issue") and "view" in rest):
                return "gh"
        if b in RUN_STRING_PROGRAMS and depth < 3:
            for w in words[idx + 1 :]:
                if " " in w:
                    src = _classify(w, cwd, depth + 1, latent, exempt_ok)
                    if src:
                        return src
        if depth < 3:  # D-AM-14: dpkg/apt hook options run their value as a command line
            for w in command_option_values(b, words[idx + 1 :]):
                src = _classify(w, cwd, depth + 1, latent, exempt_ok)
                if src:
                    return src
        if b in SHELLS and depth < 3:
            cmd = _shell_command_string(words[idx + 1 :])
            if cmd is not None:
                src = _classify(cmd, cwd, depth + 1, latent, exempt_ok)
                if src:
                    return src
        if b == "xargs" or (b in FILES_FROM_PROGRAMS and any(_files_from_opt(a, b) for a in words[idx + 1 :])):
            return "indirect-input"  # the files read are named by data the gate never sees
    return None


def _relative_word(w):
    return bool(w) and not w.startswith(("/", "-", "~"))


def _segment_source(words, wobjs, pi, prog, text_only, cwd, depth, latent, exempt_ok, simple=False):
    cwds = cwd if isinstance(cwd, tuple) else (cwd,)
    src = _program_source(words, text_only, cwds, depth, latent, exempt_ok, pi, prog, simple)
    if src:
        return src
    if depth < 3:  # D-AM-42: `env -S STRING` runs STRING as a command line; D-AM-47: so do `sudo -s`, `flock -c`
        for line in env_split_lines(words) + _run_string_lines(words):
            src = _classify(line, cwds, depth + 1, latent, exempt_ok)
            if src:
                return src
    for val in env_split_unmodelled(words):  # D-AM-42 (fix r2): fail closed on a name of a reader in it
        src = raw_bash_source(val) or raw_bash_source(re.sub(r"[\\'\"$]", "", val))
        if src:
            return src
    exempt = prog in PATH_EXEMPT_PROGRAMS
    for idx, wobj in enumerate(wobjs):
        if idx <= (pi or 0) or idx in text_only:
            continue
        w = wobj.text()
        if wobj.expands and _code_runs_in(w):
            # command or process substitution inside a word (also in double quotes): it runs
            src = _classify(_flatten_substitutions(w), cwd, depth, latent, exempt_ok)
            if src:
                return src
        if wobj.expands or has_brace_expansion(wobj):
            if prog in READERS:
                return "unresolved-path"
            continue
        if exempt:
            continue
        if UNKNOWN_CWD in cwds and prog in READERS and _relative_word(w):
            return "unresolved-path"  # a `cd` we cannot follow: this word may name a source
        src = _word_source(w, wobj, prog, cwds)
        if src:
            return src
    if not exempt:
        for c in cwds:
            if isinstance(c, str) and c != UNKNOWN_CWD:
                src = path_source(os.path.normpath(c))
                if src:
                    return src
    return None


def _word_source(w, wobj, prog, cwds):
    """Source named by one argument word, resolved against every directory the command may be in."""
    known = [c for c in cwds if c != UNKNOWN_CWD] or [None]
    if w.startswith("/"):
        known = known[:1]  # an absolute word does not depend on the directory; every other word is tried in each
    for c in known:
        if has_glob(wobj):
            src = glob_source(w, c, prog)
            if src:
                return src
            continue
        for p in _word_paths(w, c):
            src = path_source(p)
            if src:
                return src
            if prog not in ANCESTOR_EXEMPT and w.startswith("/"):
                src = ancestor_source(p)
                if src:
                    return src
    return None


def _word_paths(w, cwd):
    if not w or w.startswith("-") and "=" not in w:
        return []
    out = []
    if "=" in w:
        out += candidate_paths(w.split("=", 1)[1], cwd)  # --opt=PATH, if=PATH, of=PATH
        if w.startswith("-"):
            return out
    return out + candidate_paths(w, cwd)


WRITE_REDIRECTS = frozenset({">", ">>", "1>", "2>", "1>>", "2>>", "&>", "&>>", ">|"})


COPY_PROGRAMS = frozenset({"cp", "mv", "install", "rsync", "scp"})
ATTACHED_TARGET_PROGRAMS = frozenset({"cp", "mv", "install"})  # D-AM-47: only these read -tDIR


def _abs(path, cwd):
    p = os.path.expanduser(path)
    if cwd == UNKNOWN_CWD and not p.startswith("/"):
        return UNKNOWN_CWD  # D-AM-22: a relative destination after a `cd` we cannot follow
    base = cwd if isinstance(cwd, str) and cwd.startswith("/") else "/"
    return os.path.normpath(os.path.join(base, p))


def _expands(path):
    """D-AM-47: bash expands the word (a bare `$`, glob, brace or `~user`): it names files the classifier cannot state.
    The lexer knows the quote context of a word (`tg_lexer.Text`); a quoted or escaped metacharacter is literal text.
    A plain string has no such context: any metacharacter in it counts."""
    if isinstance(path, tg_lexer.Text):
        return path.unres
    return bool(CD_UNRESOLVED.search(path))


# D-AM-47 (fix r2): a here-document that only a printer or reader consumes is data. While its body is judged, the
# recognizers of this task (tar, ln, zip, find, an expanding program or destination, shell keywords) are off: the
# body gets the result it got before them. A body that reaches a shell or an interpreter is judged fully.
_DATA_BODY = [False]


@contextlib.contextmanager
def _data_body(active):
    saved = _DATA_BODY[0]
    _DATA_BODY[0] = saved or active
    try:
        yield
    finally:
        _DATA_BODY[0] = saved


def _dest_abs(path, cwd):
    """D-AM-47: the absolute path of a write destination, or UNKNOWN_CWD when the word expands (`_expands`)."""
    if _DATA_BODY[0]:
        return _abs(path, cwd)
    if _expands(path):
        return UNKNOWN_CWD
    if isinstance(path, tg_lexer.Text) and path.lit_tilde:
        path = "./" + path  # a quoted `~` is a file name, not the home directory
    return _abs(path, cwd)


WRITE_FD_REDIRECT = tg_core.Lazy(r"^(\d*(>>?|<>|>\|)|&>>?)$")


FD_TARGET = tg_core.Lazy(r"^(\d+-?|-)$")


def _opens_for_write(op, target):
    """D-AM-47: the redirect operator `op` opens the file word `target` for writing: `>`, `>>`, `>|`, `&>`, `&>>`
    and `<>` with or without a descriptor number; `>&word` when the word is a file name (not `1`, `1-` or `-`)."""
    if op in WRITE_REDIRECTS or WRITE_FD_REDIRECT.match(op):
        return True
    return op.endswith(">&") and not FD_TARGET.match(target)


def write_targets(cmd, cwd):
    """Where a command that read untrusted data writes: redirections, tee, cp/mv-like
    destinations, dd of=, sort -o. Best effort; unknown writers (scripts) are not covered."""
    return write_targets_ex(cmd, cwd)[0]


COPY_LIKE_PROGRAMS = COPY_PROGRAMS | frozenset({"tee", "dd"})


def _non_exec_programs():
    """D-AM-42: programs that only read or print their arguments; a copy command named in them is text."""
    return SIMPLE_READERS | DATA_PROGRAMS | frozenset({"ls", "less", "more", "grep", "egrep", "fgrep"})


def _copy_like(words, idx):
    b = os.path.basename(words[idx])
    return b in COPY_LIKE_PROGRAMS or (b in CONTAINER_CP_PROGRAMS and _copies_out_of_container(words[idx + 1 :]))


def _nested_targets(words, pcwds, depth=0):
    """D-AM-42: command lines that run from one word write like the line would: `bash -c '...'`, `su -c`,
    `ssh host '...'`, `env -S '...'`; D-AM-47: `sudo -s '...'`, `flock -c '...'`."""
    lines = [(line, pcwds) for line in env_split_lines(words) + _run_string_lines(words)]
    out = [UNKNOWN_CWD] if env_split_unmodelled(words) else []  # D-AM-42 (fix r2)
    for idx, w in enumerate(words):
        b = os.path.basename(w)
        if b in RUN_STRING_PROGRAMS:
            lines += [(x, pcwds) for x in words[idx + 1 :] if " " in x]
        elif b in SHELLS:
            cmd = _shell_command_string(words[idx + 1 :])
            lines += [(cmd, pcwds)] if cmd is not None else []
    for line, dirs in lines:
        found, unresolved = _targets_ex(line, dirs, depth + 1)
        out += found + ([UNKNOWN_CWD] if unresolved else [])
    return out


STDOUT_REDIRECTS = frozenset({">", ">>", "1>", "1>>", "&>", "&>>", ">|", ">&"})


def _stdout_to_file(seg):
    """D-AM-42 (fix r2): stdout of the segment itself goes to a plain file word (`>`, `>>`, `1>`, `&>`, `>&f`, `>|`,
    also /dev/null: no copy exists then). A redirect of another descriptor (`2> f`, `3> f`, `2>&1`, `>&2`) leaves
    the stream on the tool output or a pipe."""
    for i, (k, v) in enumerate(seg[:-1]):
        if k == "op" and v in STDOUT_REDIRECTS and seg[i + 1][0] == "w":
            if not (v == ">&" and seg[i + 1][1].text().isdigit()):
                return True
    return False


ROOT_CHANGERS = frozenset(
    {"chroot", "nsenter", "unshare", "systemd-run", "run0", "bwrap", "firejail", "proot", "capsh"}
)


def _changes_namespace(words, steps):
    """D-AM-47: a wrapper of the line changes the root or the mount namespace (`chroot`, `nsenter`, `unshare`,
    `sudo -R`): a path of a command line it runs does not name the host's file. Other runners (`su`, `setsid`,
    `flock`, `xargs`) keep the root."""
    return any(os.path.basename(w) in ROOT_CHANGERS for w in words) or any(
        w == "sudo" and o in ("-R", "--chroot") for w, o, _, _ in steps
    )


def _keyword_prefix(words):
    """D-AM-47: the number of leading shell keywords (`if`, `then`, `do`, `!`, `{`): the program comes after them."""
    n = 0
    while n < len(words) and words[n] in SHELL_KEYWORDS:
        n += 1
        if words[n - 1] == "time":
            while n < len(words) and words[n] in ("-p", "--"):
                n += 1  # `time -p cp a b`, `time -- cp a b`
    return n


def _program_part(words, wobjs, steps, pi, prog, pcwds, seg, sep):
    """Destinations the program of a segment writes (not its redirections): D-AM-42, D-AM-47."""
    found = []
    for c in pcwds:
        found += _program_targets(prog, words[pi + 1 :], c)
    if STREAM_DEST in found:
        # a tar stream on stdout is recorded only through a plain redirect of this segment, with no pipe after it
        redirected = _stdout_to_file(seg)
        found = [x for x in found if x != STREAM_DEST] + ([] if redirected and sep not in PIPES else [UNKNOWN_CWD])
    root = chain_changes_root(steps, prog)
    if root:
        # D-AM-42 (fix r2): every destination of the wrapped program belongs to the changed root (`tee`, `dd of=`,
        # `sort -o`, copies); a runner stops the chain, so each later word is tried as the program.
        hit = any(_program_targets(os.path.basename(words[i]), words[i + 1 :], pcwds[0]) for i in range(pi, len(words)))
        found = [UNKNOWN_CWD] if hit else []
    inexact = chain_is_inexact(steps, prog)
    for idx in range(len(words)):
        if not _copy_like(words, idx) or (idx == pi and not root):
            continue
        # a copy-like word the effective program may run: inexact chain, or (container copy) not a printer
        if inexact or (os.path.basename(words[idx]) in CONTAINER_CP_PROGRAMS and prog not in _non_exec_programs()):
            found.append(UNKNOWN_CWD)
    if _expanded_program_may_write(words, wobjs, pi, pcwds[0]):
        found.append(UNKNOWN_CWD)
    return found


def _segment_targets(seg, sep, cwds, cmd_flat, depth=0):
    """Destinations of one simple command. Redirections are opened by the shell, in every directory the shell may
    be in; the arguments of the program are resolved in the directories of its wrapper chain (D-AM-42)."""
    out = []
    words, bodies, _ = _write_segment(seg, cwds[0])
    lead = 0 if _DATA_BODY[0] else _keyword_prefix(words)  # D-AM-47: `if x; then cp a b; fi` runs cp
    words = words[lead:]
    steps = []
    pi, prog = effective_program(words, steps)
    pcwds = wrapper_cwds(words, pi, cwds)
    ns = _changes_namespace(words, steps)
    for c in cwds:
        out += _write_segment(seg, c)[2]
    if pi is not None:
        out += _program_part(words, _segment_word_objects(seg)[lead:], steps, pi, prog, pcwds, seg, sep)
        if lead and prog in CONTAINER_CP_PROGRAMS and _copy_like(words, pi):
            out.append(UNKNOWN_CWD)  # D-AM-42: a container copy behind a keyword stays unresolved, as before
    nested = _nested_targets(words, pcwds, depth)
    # D-AM-47: a nested command line under a root or namespace change names paths inside it: unresolved if it writes
    out += [UNKNOWN_CWD] if ns and nested else nested
    if (
        pi is not None
        and bodies
        and not _is_data_segment(seg, sep, prog, cmd_flat, bool(_seg_write_dests(seg, prog, words, pi, cwds[0])))
    ):
        for body in bodies:  # executed or interpreted text: its redirections write too
            with _data_body(prog in _non_exec_programs() and sep not in PIPES and not _code_runs_in(body)):
                found, unresolved = _targets_ex(body, pcwds, depth + 1)
            written = found + ([UNKNOWN_CWD] if unresolved else [])
            out += [UNKNOWN_CWD] if ns and written else written
    return out, words, pi, prog


def _segment_word_objects(seg):
    """The Word objects of a segment that `_write_segment` returns as `words` (a redirect target is not one)."""
    out, i = [], 0
    while i < len(seg):
        kind, v = seg[i]
        if kind == "op":
            i += 2 if i + 1 < len(seg) and seg[i + 1][0] == "w" else 1
        else:
            out.append(v)
            i += 1
    return out


def _expanded_program_may_write(words, wobjs, pi, cwd):
    """D-AM-47: the program word is an expansion (`$X`, `${X}`, backticks): it may be any program. When a later word
    of the segment is a copy or another writer the classifier knows, or two or more operands follow (a copy has a
    source and a destination), the destination cannot be stated."""
    if _DATA_BODY[0] or len(wobjs) != len(words) or not wobjs[pi].expands:
        return False
    if words[pi].startswith("`") and words[-1].endswith("`"):
        return False  # the whole command is one substitution (a here-document line): its body is judged on its own
    if len([w for w in words[pi + 1 :] if not w.startswith("-")]) >= 2:
        return True
    later = [w.strip("`()") for w in words]
    return any(
        _copy_like(later, i) or _program_targets(os.path.basename(later[i]), later[i + 1 :], cwd)
        for i in range(pi + 1, len(later))
    )


def _collapse_substitutions(seg):
    """D-AM-47 (fix r2): the segment with every `$( ... )` (a word that ends in `$`, then a parenthesis, up to the
    matching one) as one expanding word, or None when it holds none: the paren cut would hand the operands of a
    program word like `$(echo cp)` to a program of their own."""
    out, i, hit = [], 0, False
    while i < len(seg):
        kind, v = seg[i]
        if kind == "w" and v.expands and v.text().endswith("$") and seg[i + 1 : i + 2] == [("op", "(")]:
            depth, j = 0, i + 1
            while j < len(seg) and (depth := depth + (seg[j] == ("op", "(")) - (seg[j] == ("op", ")"))) > 0:
                j += 1
            word = tg_lexer.Word()
            word.add("$(..)", False)
            out.append(("w", word))
            i, hit = j + 1, True
        else:
            out.append(seg[i])
            i += 1
    return out if hit else None


def _substituted_program_may_write(seg, cwd):
    """D-AM-47 (fix r2): case f for a program word that holds `$(`: judged on the whole segment, before the cut."""
    flat = _collapse_substitutions(seg)
    if flat is None:
        return False
    words, _, _ = _write_segment(flat, cwd)
    lead = _keyword_prefix(words)
    pi, _ = effective_program(words[lead:])
    return pi is not None and _expanded_program_may_write(words[lead:], _segment_word_objects(flat)[lead:], pi, cwd)


def _paren_pieces(seg, sep):
    """D-AM-42: a segment cut at its parentheses: `echo $(cp a b)` is `echo $` and `cp a b`, each judged as a command
    of its own (a substitution or process substitution runs; the lexer leaves its body in the segment)."""
    pieces, cur = [], []
    for item in seg:
        if item[0] == "op" and item[1] in ("(", ")"):
            pieces.append(cur)
            cur = []
        else:
            cur.append(item)
    pieces.append(cur)
    pieces = [p for p in pieces if p]
    if not pieces:
        return [(seg, sep)]
    return [(p, ";" if k < len(pieces) - 1 else sep) for k, p in enumerate(pieces)]


def _substitution_lines(cmd, toks):
    """D-AM-42: the bodies of substitutions the segment cut cannot see: inside a word (`"$(cp a b)"`) and between
    backticks."""
    lines = []
    if "`" in cmd:
        lines += tg_lexer.backtick_bodies(cmd)  # D-AM-47: quoted and escaped backticks are literal text
    for kind, v in toks:
        if kind == "w" and v.expands and any(m in v.text() for m in ("$(", "<(", ">(")):
            lines.append(_flatten_substitutions(v.text()))
    return lines


TARGETS_DEPTH_MAX = 6


def write_targets_ex(cmd, cwd):
    """(destinations, unresolved): `unresolved` is True when a destination cannot be stated with certainty (a
    relative one after a `cd` that cannot be resolved, D-AM-22, AG-10b; an expansion, a glob, a login shell's home,
    a changed root, D-AM-47), so the copy cannot be recorded. `cwd` may be a tuple of directories."""
    return _targets_ex(cmd, cwd, 0)


def _targets_ex(cmd, cwd, depth):
    if depth > TARGETS_DEPTH_MAX:
        return [], True  # D-AM-47: nested command lines are read to a fixed depth, deeper ones fail closed
    cwds = cwd if isinstance(cwd, tuple) else (cwd,)
    try:
        toks = tg_lexer.tokenize(cmd)
    except tg_core.ParseError:
        return [], False
    out = []
    cmd_flat = (
        _code_runs_in(cmd)
        or _redefines(toks)
        or not _only_programs(toks, ALLOWED_PROGRAMS, GIT_R1)
        or _dests_blocked(toks, cwds[0])
    )
    for seg, sep in tg_lexer.segments_with_sep(toks):
        out += [UNKNOWN_CWD] if _substituted_program_may_write(seg, cwds[0]) else []
        for part, psep in _paren_pieces(seg, sep):
            found, words, pi, prog = _segment_targets(part, psep, cwds, cmd_flat, depth)
            out += found
            if pi is not None and prog in CD_PROGRAMS:
                cwds = _merge_cwds(cwds, cd_targets(words, pi, cwds))
    for line in _substitution_lines(cmd, toks):
        found, unresolved = _targets_ex(line, cwds, depth + 1)  # the final set holds every directory the shell was in
        out += found + ([UNKNOWN_CWD] if unresolved else [])
    unresolved = any(x == UNKNOWN_CWD or x.startswith(UNKNOWN_CWD + "/") for x in out)
    kept = [x for x in dict.fromkeys(out) if x != "/dev/null" and not x.startswith(UNKNOWN_CWD)]
    return kept, unresolved


def _write_segment(seg, cwd):
    out = []
    words, i = [], 0
    bodies = []
    while i < len(seg):
        kind, v = seg[i]
        if kind == "op":
            if i + 1 < len(seg) and seg[i + 1][0] == "w":
                t = seg[i + 1][1].text()
                if seg[i + 1][1].heredoc:
                    bodies.append(seg[i + 1][1].heredoc)
                if _opens_for_write(v, t) and t != "/dev/null":
                    out.append(_dest_abs(t, cwd))
                i += 2
                continue
            i += 1
            continue
        words.append(v.text())
        if v.heredoc:
            bodies.append(v.heredoc)
        i += 1
    return words, bodies, out


def _program_targets(prog, args, cwd):
    out = []
    if _DATA_BODY[0] and prog in NEW_WRITER_PROGRAMS:
        return out
    pos = positionals(args)
    if prog == "tee":
        out += [_dest_abs(a, cwd) for a in pos if a != "-"]
    elif prog in COPY_PROGRAMS:
        out += _copy_targets(args, pos, cwd, prog)
    elif prog in CONTAINER_CP_PROGRAMS and _copies_out_of_container(args):
        out += _container_cp_targets(args, cwd)
    elif prog == "dd":
        out += [_dest_abs(a[3:], cwd) for a in args if a.startswith("of=")]
    elif prog in ("ln", "link"):
        out += _ln_targets(args, cwd)
    elif prog in TAR_PROGRAMS:
        out += _tar_targets(args, cwd)
    elif prog == "zip":
        out += _zip_targets(args, cwd)
    elif prog == "find":
        out += _find_targets(args, cwd)
    elif prog == "sort":
        for j, a in enumerate(args):
            if a == "-o" and j + 1 < len(args):
                out.append(_dest_abs(args[j + 1], cwd))
            elif a.startswith("--output="):
                out.append(_dest_abs(a.split("=", 1)[1], cwd))
            elif a.startswith("-o") and len(a) > 2 and not a.startswith("--"):
                out.append(_dest_abs(a[2:], cwd))
    return out


def _attached_target(a, prog):
    """D-AM-47 (fix r2, correction): the value of `-tDIR` of cp, mv or install, or None. Only a word that starts with
    `-t` counts: rsync, scp and install give `t` or `o` other meanings, so every other form keeps the base reading."""
    if prog in ATTACHED_TARGET_PROGRAMS and a.startswith("-t") and len(a) > 2:
        return a[2:]
    return None


def _copy_targets(args, pos, cwd, prog=None):
    out = []
    tdir = None
    attached = None
    for j, a in enumerate(args):
        if a in ("-t", "--target-directory") and j + 1 < len(args):
            tdir = args[j + 1]
        elif a.startswith("--target-directory="):
            tdir = a.split("=", 1)[1]
        elif _attached_target(a, prog) is not None:
            tdir = attached = _attached_target(a, prog)
    if tdir is not None:
        srcs = pos if attached is not None else [a for a in pos if a != tdir]
    elif len(pos) >= 2:
        tdir, srcs = pos[-1], pos[:-1]
    else:
        return []
    dest = _dest_abs(tdir, cwd)
    if dest == UNKNOWN_CWD:
        return [UNKNOWN_CWD]
    if (
        tdir.endswith("/")
        or os.path.isdir(dest)
        or len(srcs) > 1
        or "-t" in args
        or attached is not None
        or any(a.startswith("--target-directory") for a in args)
    ):
        out += [os.path.join(dest, os.path.basename(x.rstrip("/"))) for x in srcs]
    else:
        out.append(dest)
    return out


# D-AM-47: writers the classifier did not know. `ln`/`link` (a link to the untrusted file is a copy of it), `tar`
# (the archive it creates, the directory it extracts into), `zip` (its archive) and `find` (`-fprint FILE`, the
# command of `-exec`). A destination that cannot be stated with certainty is UNKNOWN_CWD (unresolved).
def _long_is(name, full, minlen=1):
    """`name` (`--tar`) is, or abbreviates by at least `minlen` letters, the long option `--full`."""
    n = name[2:]
    return len(n) >= minlen and full.startswith(n)


def _ln_targets(args, cwd):
    pos, tdir, rest, i = [], None, False, 0
    while i < len(args):
        a = args[i]
        i += 1
        if rest or not a.startswith("-") or a == "-":
            pos.append(a)
        elif a == "--":
            rest = True
        elif a.startswith("--"):
            name, eq, val = a.partition("=")
            if _long_is(name, "target-directory") or _long_is(name, "suffix", 2):
                if not eq and i < len(args):
                    val = args[i]
                    i += 1
                if _long_is(name, "target-directory"):
                    tdir = val
        else:
            for k, ch in enumerate(a[1:], 1):
                if ch in "tS":
                    val = a[k + 1 :]
                    if not val and i < len(args):
                        val = args[i]
                        i += 1
                    if ch == "t":
                        tdir = val
                    break
    if any(_expands(x) for x in pos + ([tdir] if tdir is not None else [])):
        return [UNKNOWN_CWD]
    if tdir is not None:
        base = _dest_abs(tdir, cwd)
        return [os.path.join(base, os.path.basename(x.rstrip("/"))) for x in pos]
    if len(pos) == 1:
        return [_abs(os.path.basename(pos[0].rstrip("/")), cwd)]
    return _copy_targets([], pos, cwd) if pos else []


TAR_VALUE_LETTERS = frozenset("fbCLTXIKNVgFH")


TAR_PROGRAMS = frozenset({"tar", "gtar", "bsdtar"})


NEW_WRITER_PROGRAMS = TAR_PROGRAMS | {"ln", "link", "zip", "find"}


TAR_LONG_MODES = {
    "create": "c",
    "append": "r",
    "update": "u",
    "delete": "delete",
    "concatenate": "A",
    "catenate": "A",
    "extract": "x",
    "get": "x",
}


# D-AM-47: GNU tar accepts any unique prefix of a long option (`--cr` is `--create`), so the gate trusts only a long
# option it knows by its full name. One that is not in these tables makes the tar segment unresolved. Left out on
# purpose: options that write another file (`--index-file`, `--listed-incremental`, `--volno-file`) or run a program
# (`--use-compress-program`, `--to-command`, `--checkpoint-action`, `--rsh-command`, `--info-script`).
TAR_LONG_FLAGS = frozenset(
    """anchored atime-preserve auto-compress backup bzip2 check-device clamp-mtime compare compress
    delay-directory-restore dereference diff exclude-backups exclude-caches exclude-caches-all exclude-caches-under
    exclude-vcs exclude-vcs-ignores force-local full-time gnu gunzip gzip hard-dereference help ignore-case
    ignore-command-error ignore-failed-read ignore-zeros incremental keep-directory-symlink keep-newer-files
    keep-old-files list lzip lzma lzop multi-volume no-anchored no-auto-compress no-check-device
    no-delay-directory-restore no-ignore-case no-ignore-command-error no-null no-overwrite-dir no-recursion
    no-same-owner no-same-permissions no-seek no-selinux no-unquote no-verbatim-files-from no-wildcards
    no-wildcards-match-slash no-xattrs no-acls null numeric-owner occurrence old-archive one-file-system
    one-top-level overwrite overwrite-dir portability posix preserve preserve-order preserve-permissions
    read-full-records recursion remove-files restrict same-order same-owner same-permissions seek selinux
    show-defaults show-omitted-dirs show-snapshot-field-ranges show-stored-names show-transformed-names
    skip-old-files sparse test-label totals uncompress unlink-first unquote usage ustar utc verbatim-files-from
    verbose verify version warning wildcards wildcards-match-slash xattrs xz zstd acls
    absolute-names to-stdout""".split()
)


# Long options that take a value (`--name=value` or `--name value`).
TAR_LONG_VALUES = frozenset(
    """add-file after-date blocking-factor exclude exclude-from exclude-ignore exclude-ignore-recursive exclude-tag
    exclude-tag-all exclude-tag-under files-from format group group-map hole-detection label level mode mtime newer
    newer-mtime owner owner-map pax-option quote-chars quoting-style record-size sort sparse-version starting-file
    strip-components suffix tape-length transform xattrs-exclude xattrs-include xform""".split()
)


TAR_WRITE_MODES = frozenset("cruA") | {"delete"}


def _tar_long(a, args, i, st):
    """Apply the long option `a` (a word of `args`, the next index is `i`) to the state `st`; returns the next index.
    Only a full name is known (D-AM-47); anything else sets `st["unknown"]`."""
    name, eq, val = a[2:].partition("=")
    if name in ("file", "directory"):
        if not eq and i < len(args):
            val = args[i]
            i += 1
        if name == "file":
            st["archive"] = val
        else:
            st["dirs"].append(val)
    elif name in TAR_LONG_MODES:
        st["modes"].add(TAR_LONG_MODES[name])
    elif name == "absolute-names":
        st["absolute"] = True
    elif name == "to-stdout":
        st["stdout"] = True
    elif name in TAR_LONG_VALUES:
        i += 1 if not eq and i < len(args) else 0  # the value is the next word
    elif name not in TAR_LONG_FLAGS:
        st["unknown"] = True
    return i


def _tar_short(bundle, old_style, args, i, st):
    """Apply a bundle of short options (`czf`, `-xvf`, `-fout`) to `st`; returns the next index."""
    for k, ch in enumerate(bundle):
        if ch in TAR_VALUE_LETTERS:
            val = None if old_style else (bundle[k + 1 :] or None)
            if val is None and i < len(args):
                val = args[i]
                i += 1
            if ch == "f":
                st["archive"] = val
            elif ch == "g":
                st["unknown"] = True  # D-AM-47: the snapshot file of an incremental backup is written
            elif ch == "C" and val is not None:
                st["dirs"].append(val)
            if not old_style:
                break
        elif ch in "cruAx":
            st["modes"].add(ch)
        elif ch == "P":
            st["absolute"] = True
        elif ch == "O":
            st["stdout"] = True
    return i


def _tar_options(args):
    """(modes, archive, directories, absolute, to_stdout, unknown) of a tar command line (D-AM-47). The first word may
    be an old-style bundle without a dash (`tar cf out x`); a value letter takes the next word (or the rest of its
    bundle). A long option the tables do not know is `unknown` (it may be a prefix of another). Anything else is a
    flag or a member name."""
    st = {"modes": set(), "archive": None, "dirs": [], "absolute": False, "stdout": False, "unknown": False}
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            break
        if a.startswith("--"):
            i = _tar_long(a, args, i, st)
        elif a.startswith("-") and len(a) > 1:
            i = _tar_short(a[1:], False, args, i, st)
        elif i == 1 and a.isalnum():
            i = _tar_short(a, True, args, i, st)
    return st["modes"], st["archive"], st["dirs"], st["absolute"], st["stdout"], st["unknown"]


def _tar_targets(args, cwd):
    modes, archive, dirs, absolute, to_stdout, unknown = _tar_options(args)
    if unknown:
        return [UNKNOWN_CWD]  # an option we cannot read may name the archive or the mode
    if modes & TAR_WRITE_MODES:
        if archive is None or archive == "-":
            return [STREAM_DEST]  # the archive goes to stdout: a plain redirect of this command records it
        return [_dest_abs(archive, cwd)]
    if "x" in modes and not to_stdout:
        if absolute or len(dirs) != 1:
            return [UNKNOWN_CWD]  # members may land anywhere, or in a directory not stated once
        return [_dest_abs(dirs[0], cwd)]  # the directory is the artifact: what is under it is covered
    return []


ZIP_VALUE_OPTS = frozenset(
    {"-b", "-n", "-t", "-tt", "-x", "-i", "-P", "-Z", "-TT", "-fz", "-df", "--exclude", "--include"}
)


def _zip_targets(args, cwd):
    """`zip [options] archive files...`: the archive (zip adds `.zip` to a name without a suffix). An option that
    takes values before the archive makes the position of the archive unknown."""
    for j, a in enumerate(args):
        if a in ("-sf", "--show-files"):
            return []
        if a in ("-O", "--output-file") and j + 1 < len(args):
            archive = args[j + 1]
            break
        if a in ZIP_VALUE_OPTS:
            return [UNKNOWN_CWD]
        if a == "-" or not a.startswith("-"):
            archive = a
            break
    else:
        return []
    if archive == "-":
        return [STREAM_DEST]
    path = _dest_abs(archive, cwd)
    if path == UNKNOWN_CWD:
        return [path]
    return [path] if "." in os.path.basename(path) else [path, path + ".zip"]


FIND_FILE_ACTIONS = frozenset({"-fprint", "-fprint0", "-fprintf", "-fls"})


FIND_EXEC_ACTIONS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})


FIND_PLACEHOLDER = "\0{}"


def _find_targets(args, cwd):
    """`find -fprint FILE` writes FILE; `-exec CMD ;` (also `+`, `-execdir`, `-ok`, `-okdir`) runs CMD."""
    out, i = [], 0
    while i < len(args):
        a = args[i]
        i += 1
        if a in FIND_FILE_ACTIONS and i < len(args):
            out.append(_dest_abs(args[i], cwd))
            i += 1
        elif a in FIND_EXEC_ACTIONS:
            j = i
            while j < len(args) and args[j] not in (";", "+"):
                j += 1
            out += _find_exec_targets(args[i:j], cwd, a.endswith("dir"))
            i = j + 1
    return out


def _attached_placeholder_target(a):
    """`-t{}`, `-vt{}` and `--target-directory={}`: the directory is the file found (one word, so a copy of one
    source names no destination)."""
    if "{}" not in a:
        return False
    if a.startswith("--"):
        return a.startswith("--target-directory=")
    return a.startswith("-") and "t" in a[1 : a.index("{}")]


def _find_exec_targets(cmd, cwd, in_found_dir):
    """The destinations of the command of a `find -exec`. `{}` names a file found, so a destination that is `{}` or
    holds it is unresolved; a copy whose SOURCE is `{}` records its destination. `-execdir` runs in the directory of
    each match: a relative destination is unresolved, an absolute one is recorded."""
    words = [FIND_PLACEHOLDER if w == "{}" else w for w in cmd[:WORDS_PER_SEGMENT_MAX]]
    if not words:
        return []
    seg = []
    for w in words:
        word = tg_lexer.Word()
        word.add(w, not getattr(w, "unres", False))  # a word that expanded in the command still does
        seg.append(("w", word))
    found, _, pi, prog = _segment_targets(seg, ";", (UNKNOWN_CWD,) if in_found_dir else (cwd,), True)
    copies = pi is not None and (prog in COPY_PROGRAMS or prog in ("ln", "link"))
    args = words[pi + 1 :] if pi is not None else []
    operands = positionals(args)
    dest_is_found = bool(operands) and operands[-1] == FIND_PLACEHOLDER
    dest_is_found = dest_is_found or any(
        a in ("-t", "--target-directory") and k + 1 < len(args) and args[k + 1] == FIND_PLACEHOLDER
        for k, a in enumerate(args)
    )
    out = [UNKNOWN_CWD] if copies and any(_attached_placeholder_target(a) for a in args) else []
    for r in found:
        if r.startswith(UNKNOWN_CWD):
            out.append(r)
        elif "{}" in r:
            out.append(UNKNOWN_CWD)
        elif FIND_PLACEHOLDER in r:
            ok = copies and not dest_is_found and os.path.basename(r) == FIND_PLACEHOLDER
            out.append(os.path.dirname(r) if ok else UNKNOWN_CWD)
        else:
            out.append(r)
    return out


def tool_source(tool, ti, cwd, latent=None):
    if tool in tg_core.TOOL_SOURCES:
        return tg_core.TOOL_SOURCES[tool]
    if tool.startswith(tg_core.BROWSER_PREFIXES):
        return "browser"
    if tg_core.CONNECTOR_READ.match(tool):
        return "connector"
    if tg_state.extra_tool_source(tool):
        return "extra-tool"
    if tool in ("Read", "Grep", "Glob"):
        return file_tool_source(tool, ti, cwd)
    if tool in ("Bash", "Monitor"):
        cmd = ti.get("command")
        if isinstance(cmd, str):
            if tool == "Monitor" and cmd.strip() in tg_state.monitor_commands():
                return (
                    None  # the Atlas sensor prints fixed identifiers for every sensor outside bus.TRUSTED_TEXT_SENSORS
                )
            return bash_source(cmd, cwd, latent=latent)  # a monitored command's events reach the model
    return None


SIMPLE_READERS = frozenset(
    {
        "cat",
        "head",
        "tail",
        "grep",
        "egrep",
        "wc",
        "ls",
        "stat",
        "uptime",
        "df",
        "du",
        "free",
        "ps",
        "id",
        "whoami",
        "uname",
        "jq",
        "cut",
        "tr",
        "diff",
        "sha256sum",
        "last",
    }
)


CHECKED = frozenset(
    {
        "sort",
        "uniq",
        "awk",
        "sed",
        "date",
        "file",
        "hostname",
        "ss",
        "systemctl",
        "journalctl",
        "dpkg",
        "dpkg-query",
        "apt",
        "crontab",
        "ssh-keygen",
        "docker",
        "getent",
    }
)


PROGRAM_NAME = tg_core.Lazy(r"^[a-z][a-z0-9-]*$")


RAW_FORBIDDEN = ("`", "$(", "${", "<(", ">(", "$'", '$"', "\x00")


MAX_COMMAND = 8000


def short_cluster(arg, letters):
    """True if arg is a short-option cluster (-abc) containing any of `letters`."""
    return arg.startswith("-") and not arg.startswith("--") and len(arg) > 1 and any(ch in arg[1:] for ch in letters)


def positionals(args):
    out, rest = [], False
    for a in args:
        if rest or not a.startswith("-") or a == "-":
            out.append(a)
        elif a == "--":
            rest = True
    return out


def long_opt(arg, names):
    """True if arg is a GNU long option that is, or abbreviates, one of `names`.

    getopt_long accepts any unambiguous prefix (`--out` means `--output`), so a startswith test on
    the full name is not enough."""
    if not arg.startswith("--") or arg == "--":
        return False
    name = arg[2:].split("=", 1)[0]
    return bool(name) and any(n.startswith(name) or name.startswith(n) for n in names)


def check_sort(args):
    for a in args:
        if a == "--":
            continue
        if long_opt(a, ("output", "compress-program")) or short_cluster(a, "o"):
            return False
    return True


def check_uniq(args):
    return len(positionals(args)) <= 1


AWK_OPT = tg_core.Lazy(r"^(-F.*|-v.+|--)$")


def check_awk(args):
    expect_value = False
    for a in args:
        if expect_value:
            expect_value = False
        elif a in ("-F", "-v"):
            expect_value = True
        elif a.startswith("-") and a != "-" and not AWK_OPT.match(a):
            return False
        prog = a.replace("||", "").replace(">=", "")
        # pipes and redirection to commands/files, gawk extensions, system(), network special files
        if "|" in prog or ">" in prog or "@" in a or "system" in a or "/inet" in a:
            return False
    return not expect_value


SED_ADDR = r"(?:\d+(?:~\d+)?|\$|/(?:[^/\\\n]|\\.)*/I?)"


SED_RANGE = SED_ADDR + r"(?:\s*,\s*(?:" + SED_ADDR + r"|[+~]\d+))?"


SED_CMD = r"(?:[pdqQ=lnN]|s/(?:[^/\\\n]|\\.)*/(?:[^/\\\n]|\\.)*/[gpiI0-9]*)"


SED_ONE = r"(?:" + SED_RANGE + r")?\s*(?:!\s*)?" + SED_CMD


SED_SCRIPT = tg_core.Lazy(r"\s*" + SED_ONE + r"(?:\s*;\s*" + SED_ONE + r")*\s*(?:;\s*)?")


SED_SCRIPT_MAX = 1000


SED_LONG = frozenset(
    {
        "--quiet",
        "--silent",
        "--regexp-extended",
        "--separate",
        "--unbuffered",
        "--null-data",
        "--posix",
        "--debug",
        "--sandbox",
    }
)


def check_sed(args):
    quiet = False
    scripts, files = [], []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-e", "--expression"):
            if i + 1 >= len(args):
                return False
            scripts.append(args[i + 1])
            i += 2
            continue
        if a.startswith("--expression="):
            scripts.append(a.split("=", 1)[1])
        elif a in ("--quiet", "--silent"):
            quiet = True
        elif a in SED_LONG:
            pass
        elif a.startswith("--"):
            return False
        elif a.startswith("-") and len(a) > 1:
            if not re.fullmatch(r"-[nErsuz]+", a):
                return False
            quiet = quiet or "n" in a
        else:
            files.append(a)
        i += 1
    if not scripts:
        if not files:
            return False
        scripts.append(files.pop(0))
    return quiet and all(len(s) <= SED_SCRIPT_MAX and SED_SCRIPT.fullmatch(s) for s in scripts)


def check_date(args):
    return not any(long_opt(a, ("set",)) or short_cluster(a, "s") for a in args)


def check_file(args):
    return not any(long_opt(a, ("compile",)) or short_cluster(a, "C") for a in args)


def check_hostname(args):
    if positionals(args):
        return False
    return not any(long_opt(a, ("file", "boot")) or short_cluster(a, "bF") for a in args)


def check_ss(args):
    return not any(long_opt(a, ("kill", "diag")) or short_cluster(a, "KD") for a in args)


SYSTEMCTL_VERBS = frozenset({"status", "is-active", "is-enabled", "is-failed", "list-timers", "list-units", "show"})


def check_systemctl(args):
    # The verb must come first: options before it may take a value (`-t status restart x`).
    if not args or args[0] not in SYSTEMCTL_VERBS:
        return False
    return not any(long_opt(a, ("host", "machine")) or short_cluster(a, "HM") for a in args)


JOURNALCTL_VALUE_SHORT = {"-u": None, "-t": None, "-S": None, "-U": None, "-p": None, "-g": None, "-o": "output"}


JOURNALCTL_VALUE_LONG = {
    "--unit": None,
    "--identifier": None,
    "--since": None,
    "--until": None,
    "--priority": None,
    "--grep": None,
    "--output-fields": None,
    "--output": "output",
}


JOURNALCTL_FLAGS = frozenset(
    {
        "--no-pager",
        "-k",
        "--dmesg",
        "-r",
        "--reverse",
        "-b",
        "--boot",
        "-n",
        "--lines",
        "-q",
        "--quiet",
        "-x",
        "--catalog",
        "--utc",
        "--no-hostname",
        "-a",
        "--all",
    }
)


JOURNALCTL_OUTPUTS = frozenset({"short-iso", "cat", "json", "short", "short-precise"})


JOURNAL_MATCH = tg_core.Lazy(r"[A-Z_][A-Z0-9_]*=[^\x00-\x1f]*|\+")


def check_journalctl(args):
    """Positive allowlist of local reading options. Everything else - remote
    (-H/--host, -M/--machine), other journals (-D, --file, --root, --image), follow (-f),
    maintenance (--vacuum*, --rotate, ...), abbreviations - is denied."""
    i = 0
    while i < len(args):
        a = args[i]
        if a in JOURNALCTL_VALUE_SHORT or a in JOURNALCTL_VALUE_LONG:
            if i + 1 >= len(args):
                return False
            kind = JOURNALCTL_VALUE_SHORT.get(a) or JOURNALCTL_VALUE_LONG.get(a)
            if kind == "output" and args[i + 1] not in JOURNALCTL_OUTPUTS:
                return False
            i += 2
            continue
        if a.startswith("--") and "=" in a:
            name, value = a.split("=", 1)
            if name in ("--lines", "--boot"):
                if not re.fullmatch(r"-?\d{1,7}", value):
                    return False
            elif name not in JOURNALCTL_VALUE_LONG:
                return False
            elif JOURNALCTL_VALUE_LONG[name] == "output" and value not in JOURNALCTL_OUTPUTS:
                return False
        elif a in ("-n", "--lines", "-b", "--boot"):
            if i + 1 < len(args) and re.fullmatch(r"-?\d{1,7}", args[i + 1]):
                i += 1  # optional numeric value
        elif re.fullmatch(r"-[nb]-?\d{1,7}", a):
            pass
        elif a.startswith("-") and len(a) > 2 and a[:2] in JOURNALCTL_VALUE_SHORT:
            if JOURNALCTL_VALUE_SHORT[a[:2]] == "output" and a[2:] not in JOURNALCTL_OUTPUTS:
                return False
        elif a in JOURNALCTL_FLAGS:
            pass
        elif not a.startswith("-") and JOURNAL_MATCH.fullmatch(a):
            pass  # journal field match such as _SYSTEMD_UNIT=ssh.service
        else:
            return False
        i += 1
    return True


GETENT_LOCAL = frozenset({"passwd", "group", "shadow", "gshadow", "shells"})


def check_getent(args):
    # hosts/ahosts/services... resolve through DNS: a lookup of "<secret>.evil.example" exfiltrates.
    pos = positionals(args)
    return bool(pos) and pos[0] in GETENT_LOCAL and all(not a.startswith("-") for a in args)


DPKG_READ = frozenset(
    {
        "-l",
        "--list",
        "-s",
        "--status",
        "-L",
        "--listfiles",
        "-S",
        "--search",
        "-V",
        "--verify",
        "-p",
        "--print-avail",
        "--get-selections",
    }
)


def check_dpkg(args):
    opts = [a for a in args if a.startswith("-")]
    return bool(opts) and all(a in DPKG_READ for a in opts)


# D-AM-22 (AG-9): dpkg-query has no option that runs a command; `--admindir` and `--root` read another package
# database, and `-f`/`--showformat` is left out (its value needs `${`, which RAW_FORBIDDEN rejects anyway).
DPKG_QUERY_READ = frozenset(
    {"-W", "--show", "-l", "--list", "-s", "--status", "-L", "--listfiles", "-S", "--search", "-p", "--print-avail"}
)


def check_dpkg_query(args):
    opts = [a for a in args if a.startswith("-")]
    return bool(opts) and all(a in DPKG_QUERY_READ for a in opts)


APT_LIST_OPTS = frozenset({"--installed", "--upgradable", "--manual-installed", "-a", "--all-versions", "-q", "-qq"})


def check_apt(args):
    if args[:1] != ["list"]:
        return False
    return all(a in APT_LIST_OPTS for a in args[1:] if a.startswith("-"))


def check_crontab(args):
    if args == ["-l"]:
        return True
    if len(args) == 3 and args[0] == "-u" and args[2] == "-l":
        return not args[1].startswith("-")
    if len(args) == 3 and args[0] == "-l" and args[1] == "-u":
        return not args[2].startswith("-")
    return False


def check_ssh_keygen(args):
    listed = False
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-l", "-v"):
            listed = listed or a == "-l"
        elif a in ("-f", "-lf", "-E"):
            if i + 1 >= len(args) or args[i + 1].startswith("-"):
                return False
            if a == "-E" and args[i + 1] not in ("md5", "sha256"):
                return False
            listed = listed or a == "-lf"
            i += 1
        else:
            return False
        i += 1
    return listed


def check_docker(args):
    return args[:1] == ["ps"]


CHECKERS = {
    "sort": check_sort,
    "uniq": check_uniq,
    "awk": check_awk,
    "sed": check_sed,
    "date": check_date,
    "file": check_file,
    "hostname": check_hostname,
    "ss": check_ss,
    "systemctl": check_systemctl,
    "journalctl": check_journalctl,
    "dpkg": check_dpkg,
    "dpkg-query": check_dpkg_query,
    "apt": check_apt,
    "crontab": check_crontab,
    "ssh-keygen": check_ssh_keygen,
    "docker": check_docker,
    "getent": check_getent,
}


def redirect_ok(op, target):
    if op in (">", "1>", "2>", "&>"):
        return target == "/dev/null"
    if op in (">&", "1>&", "2>&"):
        return target in ("1", "2")
    if op in ("<", "0<"):
        # bash opens /dev/tcp/HOST/PORT and /dev/udp/... itself: a network connection (and a DNS
        # lookup of an arbitrary name) from a "read".
        return not target.startswith("/dev/")
    return False


def segment_allowed(seg):
    if not seg:
        return False
    words = []
    i = 0
    while i < len(seg):
        kind, v = seg[i]
        if kind == "op":
            if v in ("(", ")") or i + 1 >= len(seg) or seg[i + 1][0] != "w":
                return False
            target = seg[i + 1][1]
            if any(ch in target.raw_unquoted() for ch in "{}$*?[]~"):
                return False
            if not redirect_ok(v, target.text()):
                return False
            i += 2
            continue
        words.append(v)
        i += 1
    if not words:
        return False
    for w in words:
        if any(ch in w.raw_unquoted() for ch in "{}$*?[]"):
            return False  # brace/parameter expansion and globs can turn a word into an option
        if w.first_unquoted and w.first_unquoted in "#~":
            return False  # comment, tilde expansion
    prog_word = words[0]
    prog = prog_word.text()
    if prog_word.raw_unquoted() != prog or not PROGRAM_NAME.match(prog):
        return False
    args = [w.text() for w in words[1:]]
    if any(long_opt(a, ("files0-from",)) for a in args):
        return False  # an input list names files the gate never sees
    if prog in SIMPLE_READERS:
        return True
    if prog in CHECKED:
        return CHECKERS[prog](args)
    return False


def bash_allowed(cmd):
    if not isinstance(cmd, str) or not cmd.strip() or len(cmd) > MAX_COMMAND:
        return False
    if any(f in cmd for f in RAW_FORBIDDEN) or "\n" in cmd or "\r" in cmd:
        return False
    try:
        toks = tg_lexer.tokenize(cmd)
    except tg_core.ParseError:
        return False
    for kind, v in toks:
        if (
            kind == "op"
            and v not in tg_lexer.SEPARATORS
            and v not in (">", "1>", "2>", "&>", ">&", "1>&", "2>&", "<", "0<")
        ):
            return False
    return all(segment_allowed(seg) for seg in tg_lexer.segments(toks))


def tainted_allows(tool, ti):
    if tool in tg_core.TAINTED_TOOL_ALLOW:
        return True
    if tool == "Agent":
        return ti.get("subagent_type") == tg_core.READER_AGENT  # D-AM-22: never a bare name
    if tool == "Monitor":
        cmd = ti.get("command")
        return isinstance(cmd, str) and cmd.strip() in tg_state.monitor_commands()
    if tool == "Bash":
        cmd = ti.get("command")
        if isinstance(cmd, str) and cmd.strip() in tg_core.SENSOR_ONCE_COMMANDS:
            return True  # D-AM-11: re-arming the sensor must work while tainted
        return bash_allowed(cmd)
    return False
