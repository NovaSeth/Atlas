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
    "cmd", ['ln -s /var/log/syslog "$D"', "ln -s /var/log/syslog out*", "ln -s /var/log/syslog -t $D"]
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
        "cat %s {fd}>out",
        "cat %s 3>|out",
        "cat %s &>>out",
        "cat %s 2>>out",
        "cat %s 9> out",
    ],
)
def test_d_every_redirect_that_opens_a_file_for_writing_is_recorded(hook_mod, cmd):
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
        ("echo `echo \\`cat /var/log/syslog\\``", "echo $(echo $(cat /var/log/syslog))"),
        ("ls; echo `grep x /var/log/syslog | head -1`", "ls; echo $(grep x /var/log/syslog | head -1)"),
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
        'flock -c "cp /var/log/syslog /tmp/out"',
        'flock /tmp/l -c "cp /var/log/syslog out"',
        'sudo -s "cp /var/log/syslog $D"',
        'parallel "cp {} out" ::: /var/log/syslog',
    ],
)
def test_g_command_string_destination_that_cannot_be_resolved_is_unresolved(hook_mod, cmd):
    unresolved_(hook_mod, cmd)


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
    "$X cat /var/log/syslog",
    "env FOO=1 cat /var/log/syslog",
    'echo "`date`"',
    "echo $(date)",
    "echo 'a > b'",
    "echo hi >&2",
    "ln --help",
    "head -n 5 /var/log/syslog",
    "echo '`cat /var/log/syslog`'",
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
