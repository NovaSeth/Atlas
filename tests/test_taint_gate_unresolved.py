"""A58 taint gate (D-AM-47): after an untrusted source, a write destination the classifier cannot resolve with
certainty is unresolved (`copy-unresolved`). One test per case a-j of B-AM-15, B-AM-16, B-AM-20 and B-AM-22."""

# ruff: noqa: F811  (pytest fixtures are imported from test_taint_gate and used as test arguments)
import pytest
from test_taint_gate import PROJECT, gate, hook_mod, targets  # noqa: F401

LOG = "/var/log/syslog"


def recorded(hook_mod, cmd, path):
    found, unresolved = targets(hook_mod, cmd)
    assert path in found and not unresolved, (cmd, found, unresolved)


def unresolved_(hook_mod, cmd):
    found, unresolved = targets(hook_mod, cmd)
    assert unresolved is True, (cmd, found, unresolved)


# a: ln / link


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("ln -s %s out" % LOG, PROJECT + "/out"),
        ("ln %s out" % LOG, PROJECT + "/out"),
        ("ln -sf %s out" % LOG, PROJECT + "/out"),
        ("ln -s %s" % LOG, PROJECT + "/syslog"),
        ("ln -s -t /tmp/d %s" % LOG, "/tmp/d/syslog"),
        ("ln -st /tmp/d %s" % LOG, "/tmp/d/syslog"),
        ("ln -s --target-directory=/tmp/d %s" % LOG, "/tmp/d/syslog"),
        ("link %s out" % LOG, PROJECT + "/out"),
        ("sudo ln -s %s /tmp/out" % LOG, "/tmp/out"),
    ],
)
def test_a_link_name_is_recorded(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


@pytest.mark.parametrize(
    "cmd",
    [
        'ln -s /var/log/syslog "$D"',
        "ln -s /var/log/syslog out*",
        "ln -s /var/log/syslog -t $D",
    ],
)
def test_a_link_name_that_cannot_be_resolved_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


# b: tar


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("tar cf out %s" % LOG, PROJECT + "/out"),
        ("tar -cf out %s" % LOG, PROJECT + "/out"),
        ("tar --create --file=out %s" % LOG, PROJECT + "/out"),
        ("tar --create --file out %s" % LOG, PROJECT + "/out"),
        ("tar -czf out %s" % LOG, PROJECT + "/out"),
        ("tar czf /tmp/o.tgz %s" % LOG, "/tmp/o.tgz"),
        ("tar -rf out %s" % LOG, PROJECT + "/out"),
        ("tar -uf out %s" % LOG, PROJECT + "/out"),
        ("tar -c -f /tmp/o.tar %s" % LOG, "/tmp/o.tar"),
        ("tar -cf- %s > out" % LOG, PROJECT + "/out"),
        ("tar -cf - %s > out" % LOG, PROJECT + "/out"),
        ("tar xf %s -C /tmp/d" % "/var/log/x.tar", "/tmp/d"),
        ("sudo tar -cf out %s" % LOG, PROJECT + "/out"),
    ],
)
def test_b_tar_archive_is_recorded(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


@pytest.mark.parametrize(
    "cmd",
    [
        "tar -cf - %s" % LOG,
        "tar -cf - %s | wc -c" % LOG,
        'tar -cf "$O" %s' % LOG,
        "tar xf /var/log/x.tar",
        'tar xf /var/log/x.tar -C "$D"',
        "tar xf /var/log/x.tar -C /tmp/a -C b",
        "tar --extract --file /var/log/x.tar",
        "tar xPf /var/log/x.tar -C /tmp/d",
    ],
)
def test_b_tar_that_cannot_be_resolved_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


# c: find -exec and friends


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("find /var/log -exec cp {} out \\;", PROJECT + "/out"),
        ("find /var/log -exec cp {} out ;", PROJECT + "/out"),
        ("find /var/log -ok cp {} out \\;", PROJECT + "/out"),
        ("find /var/log -exec cp {} out +", PROJECT + "/out"),
        ("find /var/log -execdir cp {} /tmp/out \\;", "/tmp/out"),
        ("find /var/log -okdir cp {} /tmp/out \\;", "/tmp/out"),
        ("find /var/log -exec sudo cp {} /tmp/out \\;", "/tmp/out"),
        ("find /var/log -exec sh -c 'cp \"$1\" out' _ {} \\;", PROJECT + "/out"),
        ("find /var/log -fprint out", PROJECT + "/out"),
        ("find /var/log -fprint0 out", PROJECT + "/out"),
        ("find /var/log -fprintf out '%p\\n'", PROJECT + "/out"),
        ("find /var/log -fls /tmp/o", "/tmp/o"),
    ],
)
def test_c_find_writes_are_recorded(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


@pytest.mark.parametrize(
    "cmd",
    [
        "find /var/log -execdir cp {} out \\;",
        "find /var/log -okdir cp {} out \\;",
        "find /var/log -exec cp {} {}.bak \\;",
        "find /var/log -exec cp x {} \\;",
        "find /var/log -exec mv {} {}.old \\;",
        "find /var/log -exec tee {} \\;",
        'find /var/log -exec cp {} "$D" \\;',
        'find /var/log -fprint "$F"',
        "find /var/log -exec chroot /srv sh -c 'cp x /tmp/o' \\;",
    ],
)
def test_c_find_writes_that_cannot_be_resolved_are_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


# d: redirects of other descriptors


@pytest.mark.parametrize(
    "cmd",
    [
        "cat %s 3>out",
        "cat %s <>out",
        "cat %s 3>>out",
        "cat %s 3<>out",
        "cat %s 3>|out",
        "cat %s &>>out",
        "cat %s 2>>out",
        "cat %s 9> out",
    ],
)
def test_d_every_redirect_that_opens_a_file_for_writing_is_recorded(hook_mod, cmd):
    recorded(hook_mod, cmd % LOG, PROJECT + "/out")


# Control rows: these passed on the base too (the base already recorded `{fd}>out`); they pin the behaviour, not a RED.
@pytest.mark.parametrize("cmd", ["cat %s {fd}>out"])
def test_d_control_named_descriptor_redirect_was_already_recorded(hook_mod, cmd):
    recorded(hook_mod, cmd % LOG, PROJECT + "/out")


@pytest.mark.parametrize("cmd", ['cat %s 3>"$F"', "cat %s > $F", "cat %s <>out*", "cat %s > ~/x/$Y"])
def test_d_redirect_to_a_word_that_expands_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd % LOG)


# e: backticks as a source


@pytest.mark.parametrize(
    "tick,dollar",
    [
        ("echo `cat /var/log/syslog`", "echo $(cat /var/log/syslog)"),
        ('echo "`cat /var/log/syslog`"', 'echo "$(cat /var/log/syslog)"'),
        ("x=`cat /var/log/syslog`", "x=$(cat /var/log/syslog)"),
        (
            "echo `echo \\`cat /var/log/syslog\\``",
            "echo $(echo $(cat /var/log/syslog))",
        ),
        (
            "ls; echo `grep x /var/log/syslog | head -1`",
            "ls; echo $(grep x /var/log/syslog | head -1)",
        ),
    ],
)
def test_e_backticks_are_a_source_like_dollar_parentheses(hook_mod, tick, dollar):
    assert hook_mod.bash_source(dollar, PROJECT) == "var-log"
    assert hook_mod.bash_source(tick, PROJECT) == hook_mod.bash_source(dollar, PROJECT)


@pytest.mark.parametrize("cmd", ["echo '`cat /var/log/syslog`'", "echo \\`cat\\` hi", "echo `date`"])
def test_e_literal_or_harmless_backticks_are_not_a_source(hook_mod, cmd):
    assert hook_mod.bash_source(cmd, PROJECT) is None


# f: a program word that is an expansion


@pytest.mark.parametrize(
    "cmd",
    [
        "$X cp /var/log/syslog out",
        "${X} cp /var/log/syslog out",
        '"$X" cp /var/log/syslog out',
        "env $X cp /var/log/syslog out",
        'env -S "$X cp /var/log/syslog out"',
        "sudo $X cp /var/log/syslog out",
        "$X tee out /var/log/syslog",
        "$X mv /var/log/syslog out",
        "`echo cp` /var/log/syslog out",
    ],
)
def test_f_variable_program_with_a_copy_word_is_unresolved(hook_mod, cmd):
    assert hook_mod.bash_source(cmd, PROJECT) == "var-log"
    unresolved_(hook_mod, cmd)


# g: sudo -s / -i and flock -c take a command string


@pytest.mark.parametrize(
    "cmd",
    [
        'sudo -s "cat /var/log/syslog"',
        'sudo -i "cat /var/log/syslog"',
        'sudo --shell "cat /var/log/syslog"',
        'sudo --login "cat /var/log/syslog"',
        'sudo -is "cat /var/log/syslog"',
        'sudo -u root -s "cat /var/log/syslog"',
        'flock -c "cat /var/log/syslog"',
        'flock /tmp/l -c "cat /var/log/syslog"',
        'flock -n /tmp/l --command "cat /var/log/syslog"',
        'doas -s "cat /var/log/syslog"',
    ],
)
def test_g_command_string_is_a_source(hook_mod, cmd):
    assert hook_mod.bash_source(cmd, PROJECT) == "var-log"


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ('sudo -s "cp /var/log/syslog out"', PROJECT + "/out"),
        ('sudo --shell "cp /var/log/syslog /tmp/out"', "/tmp/out"),
        ('sudo -i "cp /var/log/syslog /tmp/out"', "/tmp/out"),
        ('sudo -s "cat /var/log/syslog > out"', PROJECT + "/out"),
    ],
)
def test_g_command_string_destination_is_recorded(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


@pytest.mark.parametrize(
    "cmd",
    [
        'sudo -i "cp /var/log/syslog out"',
        'sudo -s "cp /var/log/syslog $D"',
        'flock -c "cp /var/log/syslog $D"',
    ],
)
def test_g_command_string_destination_that_cannot_be_resolved_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


# S-F3 (fix r1): flock and parallel do not change the root, so their strings record the destination.
@pytest.mark.parametrize(
    "cmd,expected",
    [
        ('flock -c "cp /var/log/syslog /tmp/out"', "/tmp/out"),
        ('flock /tmp/l -c "cp /var/log/syslog out"', PROJECT + "/out"),
        ('parallel "cp {} out" ::: /var/log/syslog', PROJECT + "/out"),
    ],
)
def test_g_command_string_under_a_plain_runner_records_its_destination(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


# h: a login shell runs in the target user's home


@pytest.mark.parametrize(
    "cmd",
    [
        "sudo -i cp /var/log/syslog out",
        "sudo --login cp /var/log/syslog out",
        "sudo -iu root cp /var/log/syslog out",
        "sudo -ni cp /var/log/syslog out",
        "env A=1 sudo -i cp /var/log/syslog out",
        "su - svc -c 'cp /var/log/syslog out'",
        "su -l svc -c 'cp /var/log/syslog out'",
    ],
)
def test_h_login_shell_relative_destination_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("sudo -i cp /var/log/syslog /tmp/out", "/tmp/out"),
        ("sudo --login cp /var/log/syslog /tmp/out", "/tmp/out"),
        ("sudo -s cp /var/log/syslog out", PROJECT + "/out"),
        ("sudo -u root cp /var/log/syslog out", PROJECT + "/out"),
    ],
)
def test_h_absolute_destination_stays_recorded_and_other_forms_keep_the_directory(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


# i: nested command lines under a root or namespace change


@pytest.mark.parametrize(
    "cmd",
    [
        'chroot /tmp sh -c "cp /var/log/syslog /tmp/o"',
        'sudo -R /tmp bash -c "sort -o /tmp/o /var/log/syslog"',
        'sudo --chroot=/tmp sh -c "cp /var/log/syslog /tmp/o"',
        'nsenter -t 1 -m sh -c "cp /var/log/syslog /tmp/o"',
        'unshare -m sh -c "cp /var/log/syslog /tmp/o"',
        'systemd-run --wait sh -c "cp /var/log/syslog /tmp/o"',
        'chroot /tmp sh -c "cat /var/log/syslog > /tmp/o"',
        'chroot /tmp bash -c "tee /tmp/o < /var/log/syslog"',
        "chroot /tmp sh <<EOF\ncp /var/log/syslog /tmp/o\nEOF",
    ],
)
def test_i_nested_body_under_a_root_change_is_unresolved(hook_mod, cmd):
    found, unresolved = targets(hook_mod, cmd)
    assert unresolved is True and "/tmp/o" not in found, (cmd, found, unresolved)


def test_i_nested_body_that_writes_nothing_stays_clean(hook_mod):
    assert targets(hook_mod, 'chroot /tmp sh -c "cat /var/log/syslog"') == ([], False)
    assert targets(hook_mod, 'sudo -R /tmp bash -c "grep x /var/log/syslog | wc -l"') == ([], False)


# j: quoted and escaped backticks are literal text

FINDING = "cat /var/log/syslog; printf '%s' '`docker cp c:/tmp/input -`'"


def test_j_single_quoted_backticks_are_literal_text(hook_mod):
    assert targets(hook_mod, FINDING) == ([], False)


@pytest.mark.parametrize(
    "cmd",
    [
        "cat /var/log/syslog; echo \\`docker cp c:/tmp/input -\\`",
        'cat /var/log/syslog; echo "\\`docker cp c:/tmp/input -\\`"',
        "cat /var/log/syslog; echo 'a' '`docker cp c:/tmp/input -`' 'b'",
        "cat /var/log/syslog; echo it\\'s '`docker cp c:/tmp/input -`'",
        "cat /var/log/syslog; cat <<'EOF'\nit's `docker cp c:/tmp/input -`\nEOF",
    ],
)
def test_j_escaped_and_quoted_backticks_stay_clean(hook_mod, cmd):
    assert targets(hook_mod, cmd) == ([], False)


@pytest.mark.parametrize(
    "cmd",
    [
        "cat /var/log/syslog; echo `docker cp c:/tmp/input -`",
        'cat /var/log/syslog; echo "`docker cp c:/tmp/input -`"',
        "cat /var/log/syslog; echo 'it' `docker cp c:/tmp/input -`",
        'cat /var/log/syslog; echo "it\'s" `docker cp c:/tmp/input -`',
        "cat /var/log/syslog; echo `echo \\`docker cp c:/tmp/input -\\``",
    ],
)
def test_j_executable_backticks_stay_judged(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


# Over-denial guard (D-AM-47): commands that only read or print stay clean.

HARMLESS = [
    "cat /var/log/syslog",
    "grep x /var/log/syslog | wc -l",
    "echo 'ln -s a b'",
    "printf '%s' 'tar cf out x'",
    "ls -l",
    "find /var/log -name '*.log'",
    "find . -type f -print",
    "find /var/log -type f -exec grep -l x {} \\;",
    "find . -exec echo {} \\;",
    "tar tf x.tar",
    "tar tzf x.tar.gz",
    "tar --list --file=x.tar",
    "tar --version",
    "sudo -l",
    "sudo -n true",
    "sudo cat /var/log/syslog",
    "sudo -u root ls",
    'sudo -s "cat /var/log/syslog"',
    'sudo -i "cat /var/log/syslog | wc -l"',
    "flock /tmp/l true",
    'flock -c "cat /var/log/syslog"',
    "cat x 2>&1",
    "cat x >&2",
    "cat x 2>/dev/null",
    "cat x >/dev/null 2>&1",
    "cat x 3>&-",
    "cat x 3>/dev/null",
    'echo "$X"',
    "$X --version",
    "env FOO=1 cat /var/log/syslog",
    'echo "`date`"',
    "echo $(date)",
    "echo 'a > b'",
    "echo hi >&2",
    "ln --help",
    "head -n 5 /var/log/syslog",
    "echo '`cat /var/log/syslog`'",
    "tar --list --verbose --file=x.tar",
    "tar tf x.tar | head",
    "if true; then cat /var/log/syslog; fi",
    "$X file",
    "$X -v file",
    "printf ok # `cp /var/log/syslog out`",
    "cat <<< 'a `b`'",
]


@pytest.mark.parametrize("cmd", HARMLESS)
def test_guard_harmless_commands_write_nothing(hook_mod, cmd):
    assert targets(hook_mod, cmd) == ([], False)


WRITING = [
    ("ln -s /var/log/syslog out", PROJECT + "/out"),
    ("ln /var/log/syslog out", PROJECT + "/out"),
    ("tar cf out /var/log/syslog", PROJECT + "/out"),
    ("tar --create --file=out /var/log/syslog", PROJECT + "/out"),
    ("find /var/log -exec cp {} out \\;", PROJECT + "/out"),
    ("find /var/log -fprint out", PROJECT + "/out"),
    ("cat /var/log/syslog 3>out", PROJECT + "/out"),
    ("cat /var/log/syslog <>out", PROJECT + "/out"),
    ("cat /var/log/syslog 3>>out", PROJECT + "/out"),
    ("cat /var/log/syslog > out", PROJECT + "/out"),
    ("cat /var/log/syslog >> out", PROJECT + "/out"),
    ("cat /var/log/syslog &> out", PROJECT + "/out"),
    ("cat /var/log/syslog 2> out", PROJECT + "/out"),
    ("cp /var/log/syslog out", PROJECT + "/out"),
    ("mv /var/log/syslog out", PROJECT + "/out"),
    ("install /var/log/syslog out", PROJECT + "/out"),
    ("rsync /var/log/syslog out", PROJECT + "/out"),
    ("cat /var/log/syslog | tee out", PROJECT + "/out"),
    ("dd if=/var/log/syslog of=out", PROJECT + "/out"),
    ("sort -o out /var/log/syslog", PROJECT + "/out"),
    ("sudo cp /var/log/syslog /tmp/out", "/tmp/out"),
    ("env -C /tmp cp /var/log/syslog out", "/tmp/out"),
    ('sudo -s "cp /var/log/syslog out"', PROJECT + "/out"),
    ("sudo -i cp /var/log/syslog /tmp/out", "/tmp/out"),
    ("docker cp c:/var/log/x /tmp/y", "/tmp/y"),
    ("cat /var/log/syslog; echo `cp /var/log/syslog out`", PROJECT + "/out"),
    ('cat /var/log/syslog; echo "`cp /var/log/syslog out`"', PROJECT + "/out"),
    ("bash -c 'cp /var/log/syslog out'", PROJECT + "/out"),
    ("find /var/log -type f | tar -cf out -T -", PROJECT + "/out"),
    ('printf hello > "notes[1].txt"', PROJECT + "/notes[1].txt"),
    ("printf hello > 'a b$c.txt'", PROJECT + "/a b$c.txt"),
    ("printf hello > a\\*b", PROJECT + "/a*b"),
    ('cp x "odd{1}.txt"', PROJECT + "/odd{1}.txt"),
    ("if true; then cp /var/log/syslog out; fi", PROJECT + "/out"),
    ("{ cp /var/log/syslog out; }", PROJECT + "/out"),
    ('su - root -c "cp /var/log/syslog /tmp/out"', "/tmp/out"),
    ('setsid sh -c "cp /var/log/syslog /tmp/out"', "/tmp/out"),
    ("cat /var/log/syslog; cat <<< `cp /var/log/syslog out`", PROJECT + "/out"),
    ("gtar cf out /var/log/syslog", PROJECT + "/out"),
]
UNRESOLVED = [
    "$X cp /var/log/syslog out",
    "env $X cp /var/log/syslog out",
    'env -S "$X cp /var/log/syslog out"',
    'sudo -i "cp /var/log/syslog out"',
    "sudo -i cp /var/log/syslog out",
    'chroot /tmp sh -c "cp /var/log/syslog /tmp/o"',
    'sudo -R /tmp bash -c "sort -o /tmp/o /var/log/syslog"',
    "cat /var/log/syslog; echo `docker cp c:/tmp/input -`",
    "find /var/log -execdir cp {} out \\;",
    "tar xf /var/log/x.tar",
    "tar -cf - /var/log/syslog",
    'cat /var/log/syslog > "$D"',
    'cp /var/log/syslog "$D"',
    'ln -s /var/log/syslog "$D"',
    "cat /var/log/syslog > out*",
    'cat /var/log/syslog 3>"$F"',
    "cd $X; cp /var/log/syslog out",
    "$X cat /var/log/syslog",
    "tar --cr --file=out /var/log/syslog",
    "$X /var/log/syslog out",
    "find /var/log -exec cp -t{} /var/log/syslog ;",
    'printf hello > "$D"',
    "printf hello > {a,b}",
    "cp x ~user/o",
]


@pytest.mark.parametrize("cmd,expected", WRITING)
def test_guard_writing_commands_record_their_destination(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


@pytest.mark.parametrize("cmd", UNRESOLVED)
def test_guard_unresolvable_destinations_are_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


# Hook level: the whole denial path through the hook process.


def test_hook_f_variable_program_copy_is_denied(gate):
    assert gate.bash("$X cp /var/log/syslog out") == "deny"
    assert "copy-unresolved" in gate.log_text()


def test_hook_g_login_shell_string_copy_is_denied(gate):
    assert gate.bash('sudo -i "cp /var/log/syslog out"') == "deny"
    assert "copy-unresolved" in gate.log_text()


def test_hook_i_chroot_nested_copy_is_denied(gate):
    assert gate.bash('chroot %s sh -c "cp /var/log/syslog %s/o"' % (gate.tmp, gate.tmp)) == "deny"
    assert "copy-unresolved" in gate.log_text()


def test_hook_g_command_string_source_is_seen(gate):
    assert gate.bash('sudo -s "cat /var/log/syslog"') == "allow"
    assert gate.tainted()


def test_hook_a_link_is_recorded_and_stays_tainted(gate):
    dest = gate.tmp / "link"
    assert gate.bash("ln -s /var/log/syslog %s" % dest) == "allow"
    assert gate.tainted()
    gate.prompt("Alice: ok")
    assert not gate.tainted()
    assert gate.tool("Read", {"file_path": str(dest)}) == "allow"
    assert gate.state()["source"] in ("artifact", "var-log")


def test_hook_b_tar_archive_is_recorded_and_stays_tainted(gate):
    dest = gate.tmp / "out.tar"
    assert gate.bash("tar -cf %s /var/log/syslog" % dest) == "allow"
    assert gate.tainted()
    gate.prompt("Alice: ok")
    assert not gate.tainted()
    assert gate.tool("Read", {"file_path": str(dest)}) == "allow"
    assert gate.state()["source"] == "artifact"


def test_hook_j_literal_backticks_are_not_denied(gate):
    assert gate.bash(FINDING) == "allow"
    assert gate.tainted()


# Fix round 1 (T-AM-19 fix r1)

# C-F1: a quoted or escaped metacharacter in a destination is a literal name; a bare one expands


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ('printf hello > "notes[1].txt"', PROJECT + "/notes[1].txt"),
        ("printf hello > 'a b$c.txt'", PROJECT + "/a b$c.txt"),
        ("printf hello > a\\*b", PROJECT + "/a*b"),
        ('cp x "odd{1}.txt"', PROJECT + "/odd{1}.txt"),
        ('cat x | tee "t[1]"', PROJECT + "/t[1]"),
        ('ln -s /var/log/syslog "l[1]"', PROJECT + "/l[1]"),
        ('dd if=x of="o[1]"', PROJECT + "/o[1]"),
        ('sort -o "s?" x', PROJECT + "/s?"),
        ('cat x > "~/q"', PROJECT + "/~/q"),
        ("cat x > ~/q", None),
    ],
)
def test_c_f1_quoted_or_escaped_metacharacters_are_a_literal_name(hook_mod, cmd, expected):
    found, unresolved = targets(hook_mod, cmd)
    assert unresolved is False, (cmd, found)
    assert len(found) == 1 and (expected is None or found == [expected]), (cmd, found)


@pytest.mark.parametrize(
    "cmd",
    [
        'printf hello > "$D"',
        "printf hello > $D",
        "printf hello > out*",
        'printf hello > "$(pwd)/o"',
        "cp x ~user/o",
        "printf hello > {a,b}",
        "printf hello > a?b",
        "printf hello > a[12]b",
        'printf hello > "a"$D',
        'cp x "$D"',
    ],
)
def test_c_f1_bare_expansions_stay_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


# C-F2 / S-F1: backticks after a comment, in a here-document, after a here-string


@pytest.mark.parametrize(
    "cmd",
    [
        "cat /var/log/syslog; printf ok # `cp /var/log/syslog out`",
        "cat /var/log/syslog\n# `cp /var/log/syslog out`",
        "cat /var/log/syslog; printf ok # it's `cp /var/log/syslog out`\nls",
    ],
)
def test_c_f2_comment_backticks_are_text(hook_mod, cmd):
    assert targets(hook_mod, cmd) == ([], False)


def lexer():
    import sys

    from test_taint_gate import HOOK

    sys.path.insert(0, str(HOOK.parent))
    import tg_lexer

    return tg_lexer


@pytest.mark.parametrize(
    "cmd,bodies",
    [
        ("cat <<EOF\n`pwd`\nEOF", ["pwd"]),
        ("cat <<-EOF\n\t`pwd`\n\tEOF", ["pwd"]),
        ("cat <<'EOF'\n`pwd`\nEOF", []),
        ('cat <<"EOF"\n`pwd`\nEOF', []),
        ("cat <<\\EOF\n`pwd`\nEOF", []),
        ("cat <<E'O'F\n`pwd`\nEOF", []),
        ("cat <<EOF\n\\`pwd\\`\nEOF", []),
        ("cat <<EOF\nit's \"`pwd`\nEOF", ["pwd"]),
        ("cat <<EOF\nx\nEOF\necho `pwd`", ["pwd"]),
        ("cat <<'EOF'\nx\nEOF\necho `pwd`", ["pwd"]),
        ("printf ok # `pwd`", []),
        ("printf ok #`pwd`", []),
        ("printf ok a#b `pwd`", ["pwd"]),
        ("echo \\# `pwd`", ["pwd"]),
        ("cat <<< `pwd`", ["pwd"]),
        ("cat <<< hi\necho `pwd`", ["pwd"]),
    ],
)
def test_c_f2_backtick_bodies_follow_the_quote_context(cmd, bodies):
    assert lexer().backtick_bodies(cmd) == bodies


@pytest.mark.parametrize(
    "cmd",
    [
        "cat /var/log/syslog; printf ok a#b `cp /var/log/syslog out`",
        "cat /var/log/syslog; printf ok \\ # `cp /var/log/syslog out`",
        'cat /var/log/syslog; printf ok "x"# `cp /var/log/syslog out`',
        "cat /var/log/syslog; echo $# `cp /var/log/syslog out`",
        "cat /var/log/syslog; # c\necho `cp /var/log/syslog out`",
        "cat /var/log/syslog; cat <<EOF\n`cp /var/log/syslog out`\nEOF",
        "cat /var/log/syslog; cat <<-EOF\n\t`cp /var/log/syslog out`\n\tEOF",
        "cat /var/log/syslog; cat <<EOF\nit's `cp /var/log/syslog out`\nEOF",
        "cat /var/log/syslog; cat <<EOF\nx\nEOF\necho `cp /var/log/syslog out`",
        "cat /var/log/syslog; cat <<< `cp /var/log/syslog out`",
        "cat /var/log/syslog\ncat <<< hi\necho `cp /var/log/syslog out`",
        'cat /var/log/syslog; cat <<< "`cp /var/log/syslog out`"',
    ],
)
def test_c_f2_executable_backticks_are_found(hook_mod, cmd):
    recorded(hook_mod, cmd, PROJECT + "/out")


def test_s_f1_here_string_is_not_a_here_document(hook_mod):
    assert targets(hook_mod, "cat /var/log/syslog; cat <<< `cp /var/log/syslog out`") == ([PROJECT + "/out"], False)


# S-F2: GNU tar accepts any unique prefix of a long option


@pytest.mark.parametrize(
    "cmd",
    [
        "tar --cr --file=out %s" % LOG,
        "tar --ap --file=out %s" % LOG,
        "tar --fi=out -c %s" % LOG,
        "tar --crea --fil out %s" % LOG,
        "tar --totally-unknown -cf out %s" % LOG,
        "tar -cf out --index-file=idx %s" % LOG,
        "tar -cf out --listed-incremental=snap %s" % LOG,
        "tar -cf out -g snap %s" % LOG,
    ],
)
def test_s_f2_an_unknown_or_abbreviated_tar_option_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("tar --verbose --gzip --create --file=out %s" % LOG, PROJECT + "/out"),
        ("tar --create --exclude=*.o --file out %s" % LOG, PROJECT + "/out"),
        ("bsdtar -cf out %s" % LOG, PROJECT + "/out"),
        ("gtar cf out %s" % LOG, PROJECT + "/out"),
        ("gtar --create --file=out %s" % LOG, PROJECT + "/out"),
    ],
)
def test_s_f2_known_tar_options_and_tar_names_are_recorded(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


@pytest.mark.parametrize(
    "cmd",
    [
        "tar tf x.tar",
        "tar --list -f x",
        "tar -tvf x",
        "tar --list --verbose --file=x.tar",
        "bsdtar tf x.tar",
    ],
)
def test_s_f2_tar_listing_stays_clean(hook_mod, cmd):
    assert targets(hook_mod, cmd) == ([], False)


# S-F3: only a wrapper that changes the root or the mount namespace makes a nested destination unresolved

PLAIN_WRAPPERS = [
    "busybox",
    "chpst",
    "chrt",
    "eatmydata",
    "fakeroot",
    "flock",
    "ltrace",
    "numactl",
    "parallel",
    "pkexec",
    "runcon",
    "runuser",
    "setarch",
    "setpriv",
    "setsid",
    "sg",
    "strace",
    "su",
    "taskset",
    "unbuffer",
    "watch",
    "xargs",
]


@pytest.mark.parametrize("wrapper", PLAIN_WRAPPERS)
def test_s_f3_absolute_nested_destination_under_a_plain_wrapper_is_recorded(hook_mod, wrapper):
    recorded(hook_mod, '%s sh -c "cp /var/log/syslog /tmp/out"' % wrapper, "/tmp/out")
    recorded(hook_mod, "%s sh <<EOF\ncp /var/log/syslog /tmp/out\nEOF" % wrapper, "/tmp/out")


@pytest.mark.parametrize(
    "cmd",
    [
        'su - root -c "cp /var/log/syslog /tmp/out"',
        'setsid sh -c "cp /var/log/syslog /tmp/out"',
        'sudo -i sh -c "cp /var/log/syslog /tmp/out"',
    ],
)
def test_s_f3_the_reported_commands_record_the_absolute_destination(hook_mod, cmd):
    recorded(hook_mod, cmd, "/tmp/out")


@pytest.mark.parametrize(
    "cmd",
    [
        'su - root -c "cp /var/log/syslog out"',
        'su -l root -c "cp /var/log/syslog out"',
        "sudo -i sh -c 'cp /var/log/syslog out'",
    ],
)
def test_s_f3_relative_destination_under_a_login_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


@pytest.mark.parametrize(
    "wrapper",
    [
        "chroot",
        "nsenter",
        "unshare",
        "systemd-run",
        "run0",
        "bwrap",
        "firejail",
        "proot",
        "capsh",
    ],
)
def test_s_f3_root_and_namespace_changers_stay_unresolved(hook_mod, wrapper):
    found, unresolved = targets(hook_mod, '%s sh -c "cp /var/log/syslog /tmp/out"' % wrapper)
    assert unresolved is True and "/tmp/out" not in found


# S-F4: find -exec cp -t{}


@pytest.mark.parametrize(
    "cmd",
    [
        "find /var/log -type d -exec cp -t{} /var/log/syslog ;",
        "find /var/log -type d -exec cp -t {} /var/log/syslog ;",
        "find /var/log -type d -exec cp --target-directory={} /var/log/syslog ;",
        "find /var/log -type d -exec cp -vt{} /var/log/syslog \\;",
        "find /var/log -type d -exec cp --target-directory {} /var/log/syslog \\;",
    ],
)
def test_s_f4_find_exec_target_directory_placeholder_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


# S-F5: a program word that is an expansion, with two or more operands


@pytest.mark.parametrize(
    "cmd",
    [
        "$X /var/log/syslog out",
        "${X:-cp} /var/log/syslog out",
        "env $X a b",
        "$X a b c",
        '"$X" /var/log/syslog out',
        "sudo $X /var/log/syslog out",
    ],
)
def test_s_f5_variable_program_with_two_operands_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


@pytest.mark.parametrize("cmd", ["$X --version", "$X", "$X file", "$X -v file", "env $X", "$X --opt=a"])
def test_s_f5_variable_program_with_fewer_operands_stays_clean(hook_mod, cmd):
    assert targets(hook_mod, cmd) == ([], False)


# S-F6: a shell keyword before the program does not hide the writer


@pytest.mark.parametrize(
    "cmd",
    [
        "if true; then cp /var/log/syslog out; fi",
        "! cp /var/log/syslog out",
        "{ cp /var/log/syslog out; }",
        "while true; do ln -s /var/log/syslog out; done",
        "until false; do tar -cf out /var/log/syslog; done",
        "for x in a b; do cp /var/log/syslog out; done",
        "if false; then true; else cp /var/log/syslog out; fi",
        "if true; then find /var/log -fprint out; fi",
        "if true; then cat /var/log/syslog 3>out; fi",
        "time cp /var/log/syslog out",
        "if true; then sudo cp /var/log/syslog out; fi",
    ],
)
def test_s_f6_shell_keywords_before_the_program_are_skipped(hook_mod, cmd):
    recorded(hook_mod, cmd, PROJECT + "/out")


@pytest.mark.parametrize(
    "cmd",
    [
        "if true; then cat /var/log/syslog; fi",
        "for x in a b; do echo $x; done",
        "while read l; do echo $l; done",
    ],
)
def test_s_f6_keywords_around_a_reader_stay_clean(hook_mod, cmd):
    assert targets(hook_mod, cmd) == ([], False)


# fix round 2 (S4-F1): `time` options


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("time -p cp /var/log/syslog out", PROJECT + "/out"),
        ("time -p tee out", PROJECT + "/out"),
        ("time -p sudo cp a out", PROJECT + "/out"),
        ("time -p dd if=a of=out", PROJECT + "/out"),
        ("time -- cp a out", PROJECT + "/out"),
        ("time -p cp -t out a", PROJECT + "/out/a"),
        ("time -p -- cp a out", PROJECT + "/out"),
    ],
)
def test_s4_f1_time_options_are_skipped(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


# S4-F2: a `#` is a comment only where the shell reads a new word of a command; when unsure it is not


@pytest.mark.parametrize(
    "cmd",
    [
        "echo ${x:-(#)} `cp /var/log/syslog out`",
        '[[ "#" =~ (#) ]] && echo `cp /var/log/syslog out`',
        "echo ${x:-#} `cp /var/log/syslog out`",
        "echo $(( 1 # 2 )) `cp /var/log/syslog out`",
        "(( x = 1 )) # c\necho `cp /var/log/syslog out`",
        "[[ a == # ]] && echo `cp /var/log/syslog out`",
        "echo $(echo (#) `cp /var/log/syslog out`",
    ],
)
def test_s4_f2_hash_in_a_bracket_context_is_not_a_comment(hook_mod, cmd):
    recorded(hook_mod, cmd, PROJECT + "/out")


@pytest.mark.parametrize(
    "cmd,bodies",
    [
        ("printf ok # `pwd`", []),
        ("echo ${x:-(#)} `pwd`", ["pwd"]),
        ("echo ${x} # `pwd`", []),
        ("echo $((1+2)) # `pwd`", []),
        ("echo a; # `pwd`", []),
        ("echo a | # `pwd`", []),
        ("case x in a) # `pwd`\n;; esac", []),
    ],
)
def test_s4_f2_comment_context_bodies(cmd, bodies):
    assert lexer().backtick_bodies(cmd) == bodies


# S4-F3: `<<` in arithmetic is a shift; a delimiter that is never found hides nothing


@pytest.mark.parametrize(
    "cmd",
    [
        'echo $((1<<"2"))\necho `cp /var/log/syslog out`',
        'echo $(( (1)<<"2" ))\necho `cp /var/log/syslog out`',
        '(( x = 1<<"2" ))\necho `cp /var/log/syslog out`',
        "echo $((1<<2))\necho `cp /var/log/syslog out`",
        "echo $((1<<'2'))\necho `cp /var/log/syslog out`",
    ],
)
def test_s4_f3_shift_is_not_a_here_document(hook_mod, cmd):
    recorded(hook_mod, cmd, PROJECT + "/out")


@pytest.mark.parametrize(
    "cmd,bodies",
    [
        ("cat <<'EOF'\n`pwd`", ["pwd"]),
        ("cat <<EOF\nx\n`pwd`", ["pwd"]),
        ("cat <<'EOF'\n`a`\nEOF\ncat <<'X'\n`b`", ["b"]),
        ("cat <<'EOF'\n`pwd`\nEOF", []),
        ("cat <<EOF\n`pwd`\nEOF", ["pwd"]),
        ('cat <<"2"; echo $((1<<2)) `pwd`\n`b`\n2', ["pwd"]),
    ],
)
def test_s4_f3_missing_delimiter_scans_the_rest(cmd, bodies):
    assert lexer().backtick_bodies(cmd) == bodies


# S4-F4: a program word with `$(` is an expansion


@pytest.mark.parametrize(
    "cmd",
    [
        "$(echo cp) /var/log/syslog out",
        "sudo $(echo cp) a b",
        "x$(echo c)p a b",
        "env $(echo cp) a b",
    ],
)
def test_s4_f4_command_substitution_program_word_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


@pytest.mark.parametrize("cmd", ["echo $(date) a b", "cat $(echo a) b c", "$(echo x)", "$(echo x) a"])
def test_s4_f4_substitution_in_an_argument_or_with_one_operand_stays_clean(hook_mod, cmd):
    found, unresolved = targets(hook_mod, cmd)
    assert found == [] and unresolved is False


# S4-F5: attached -tVALUE


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("cp -tout /var/log/syslog", PROJECT + "/out/syslog"),
        ("mv -tout a", PROJECT + "/out/a"),
        ("install -tout a", PROJECT + "/out/a"),
        ("ln -s -tout /var/log/syslog", PROJECT + "/out/syslog"),
    ],
)
def test_s4_f5_attached_target_directory_is_recorded(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


@pytest.mark.parametrize("cmd", ["cp -t$D a", 'cp -t"$D" a', "mv -t$D a", "install -t$D a"])
def test_s4_f5_attached_expanding_target_directory_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


# C3-F8: a character that bash leaves literal is literal


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("printf x > report[final", PROJECT + "/report[final"),
        ("printf x > price$", PROJECT + "/price$"),
        ("printf x > a$", PROJECT + "/a$"),
        ("printf x > 'x'$", PROJECT + "/x$"),
        ('printf x > "a$"', PROJECT + "/a$"),
        ("printf x > a$/b", PROJECT + "/a$/b"),
        ("printf x > a[", PROJECT + "/a["),
    ],
)
def test_c3_f8_literal_characters_are_recorded(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


@pytest.mark.parametrize(
    "cmd",
    [
        "printf x > out[12]",
        "printf x > out[a-z]",
        "printf x > $name",
        "printf x > ${name}",
        "printf x > $(echo a)",
        "printf x > $1",
        "printf x > $?",
        "printf x > a$b",
        "printf x > $'a'",
        "printf x > out[!a]",
    ],
)
def test_c3_f8_real_expansions_stay_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


# C3-F9: a here-document that only a printer or reader consumes is data; the base results stay


@pytest.mark.parametrize(
    "cmd",
    [
        "cat <<'EOF'\ntar -cf $archive input\nEOF",
        "cat <<EOF\ntar -cf out input\nEOF",
        "cat <<'EOF'\nln -s a out\nEOF",
        "cat <<'EOF'\nzip out.zip a\nEOF",
        "cat <<'EOF'\nfind . -fprint out\nEOF",
        "cat <<'EOF'\n$X a b\nEOF",
        "sudo cat <<'EOF'\ntar -cf $archive input\nEOF",
        "if true; then cat <<'EOF'\ntar -cf $archive input\nEOF\nfi",
        "cat <<'EOF'\nif true; then cp a out; fi\nEOF",
    ],
)
def test_c3_f9_here_document_data_of_a_reader_is_not_judged_by_new_rules(hook_mod, cmd):
    assert targets(hook_mod, cmd) == ([], False)


def test_c3_f9_base_results_for_data_bodies_stay(hook_mod):
    assert targets(hook_mod, "cat <<'EOF'\ncp a out\nEOF") == ([PROJECT + "/out"], False)
    assert targets(hook_mod, "cat <<'EOF'\ncp a $D\nEOF") == ([PROJECT + "/$D"], False)


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("bash <<EOF\ntar -cf out input\nEOF", PROJECT + "/out"),
        ("cat <<EOF | sh\ntar -cf out input\nEOF", PROJECT + "/out"),
        ("sudo sh <<EOF\ntar -cf out input\nEOF", PROJECT + "/out"),
        ("cat <<EOF |& bash\nln -s a out\nEOF", PROJECT + "/out"),
    ],
)
def test_c3_f9_here_document_for_a_shell_is_judged_fully(hook_mod, cmd, expected):
    recorded(hook_mod, cmd, expected)


@pytest.mark.parametrize(
    "cmd",
    [
        "bash <<EOF\ntar -cf $archive input\nEOF",
        "cat <<EOF | sh\ntar -cf $archive input\nEOF",
        "sudo sh <<EOF\ncp a $D\nEOF",
    ],
)
def test_c3_f9_here_document_for_a_shell_with_an_expansion_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


def test_c3_f9_substitution_in_a_here_document_body_is_judged_fully(hook_mod):
    recorded(hook_mod, "cat <<EOF\n$(tar -cf out /var/log/syslog)\nEOF", PROJECT + "/out")
    unresolved_(hook_mod, "cat <<EOF\n`tar -cf $archive input`\nEOF")


# R6-F1: `-tVALUE` is read only for cp, mv and install, and only when the option word starts with `-t`. Every other
# form (a `t` later in a cluster, rsync, scp) keeps the base result.


@pytest.mark.parametrize(
    "cmd",
    [
        "rsync -rtv /var/log/syslog out",
        "rsync -tz /var/log/syslog out",
        "rsync -avtz /var/log/syslog out",
        "scp -tp /var/log/syslog out",
        "install -owww-data /var/log/syslog out",
    ],
)
def test_r6_f1_t_in_another_option_keeps_the_base_destination(hook_mod, cmd):
    assert targets(hook_mod, cmd) == ([PROJECT + "/out"], False)


def test_r6_f1_t_later_in_a_cluster_keeps_the_base_result(hook_mod):
    assert targets(hook_mod, "cp -vtout a") == ([], False)


@pytest.mark.parametrize(
    "cmd,expected",
    [
        ("cp -tout /var/log/syslog", [PROJECT + "/out/syslog"]),
        ("mv -tout a", [PROJECT + "/out/a"]),
        ("install -tout a", [PROJECT + "/out/a"]),
        ("cp -t out a", [PROJECT + "/out/a"]),
    ],
)
def test_r6_f1_attached_target_of_cp_mv_install_is_still_read(hook_mod, cmd, expected):
    assert targets(hook_mod, cmd) == (expected, False)


def test_r6_f1_attached_expanding_target_stays_unresolved(hook_mod):
    unresolved_(hook_mod, "cp -t$D a")
