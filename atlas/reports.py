#!/usr/bin/env python3
"""The report archive: a report waiting for the human is never silently replaced or discarded (D-AM-47, D-AM-48).

REPORT-TO-SEND is the one report waiting in the state directory. Before it is replaced (the patrol publishes a
new one) or restored next to a newer one (`atlas.py delivered`), its bytes are kept as
REPORT-TO-SEND.undelivered.<sha256 of those bytes> (a taken name holding other bytes gets .1 .. .4). At most
SENTINEL_UNDELIVERED_KEEP archives are kept (default 20, the newest by mtime); every pruned archive is named in
drift.log. Nothing here follows a symlink, and nothing writes outside the state directory.

    reports.py publish <state dir> <temp name>   archive what REPORT-TO-SEND holds, then put the temp file in its place
                                                 (the patrol calls this; stdlib only, no catalog, no bus)
"""

import errno
import hashlib
import os
import re
import stat
import sys
import time
from datetime import UTC, datetime

REPORT = "REPORT-TO-SEND"
ARCHIVE_PREFIX = REPORT + ".undelivered."
ARCHIVE_RE = re.compile(r"REPORT-TO-SEND\.undelivered\.([0-9a-f]{64})(?:\.[1-4])?")  # the archive names, exactly
ASIDE_RE = re.compile(r"\.REPORT-TO-SEND\.aside\.(\d+)\.[0-9a-f]+")  # a publish run's set-aside slot file
STAGE_RE = re.compile(r"\.REPORT-TO-SEND\.new\.(?:([0-9]+)\.)?[A-Za-z0-9]{6,}")  # the patrol's stage: owner pid, mktemp
STAGE_OLD_SECONDS = 3600  # a stage without a pid in its name is dead-owned only when older than this
ARCHIVE_TRIES = 5  # the archive name, then .1 .. .4
DEFAULT_KEEP = 20
KEEP_ENV = "SENTINEL_UNDELIVERED_KEEP"


def read_regular(path):
    """Bytes of a regular file, never through a symlink and never blocking on a fifo (D-AM-40); OSError otherwise."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", path)
        return f.read()


def same_bytes(path, raw):
    """True when `path` is a regular file (never through a symlink) holding exactly `raw`."""
    try:
        return raw is not None and read_regular(path) == raw
    except OSError:
        return False


def copy_archive(path, dest):
    """A private copy of a regular file with its mode and mtime, for a file system that cannot link (never a symlink)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(src.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", path)
        data = src.read()
    out = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(out, "wb") as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), stat.S_IMODE(st.st_mode))
        os.utime(dest, ns=(st.st_atime_ns, st.st_mtime_ns))
    except OSError:
        _quiet_unlink(dest)
        raise


def pid_is_dead(pid):
    """True when no process has this pid; pids 0 and 1 never are a run, and a pid we may not signal is alive."""
    if pid <= 1:
        return True
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, OverflowError, ValueError):
        return True
    except OSError:
        return False
    return False


def _quiet_unlink(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def _private(base, kind):
    return os.path.join(base, ".%s.%s.%d.%s" % (REPORT, kind, os.getpid(), os.urandom(6).hex()))


def archive_file(base, path, log=None):
    """Keep the bytes of the regular file `path` as REPORT-TO-SEND.undelivered.<sha256>; return the archive's path.
    The archive is made from the bytes it is named after: `path` is hard-linked (copied when it cannot be linked) to
    a private name in `base`, THAT is read and hashed, and only then it gets the final name, never over another file
    (a taken name is reused only when it holds the same bytes, else .1 .. .4). The mode of `path` is kept. OSError
    when it cannot be done; `path` itself is never changed."""
    priv = _private(base, "arch")
    try:
        try:
            os.link(path, priv, follow_symlinks=False)
        except OSError:
            copy_archive(path, priv)
        raw = read_regular(priv)  # a symlink that was linked above fails here: never followed
        tag = hashlib.sha256(raw).hexdigest()
        for i in range(ARCHIVE_TRIES):
            cand = os.path.join(base, "%s%s%s" % (ARCHIVE_PREFIX, tag, ".%d" % i if i else ""))
            try:
                try:
                    os.link(priv, cand, follow_symlinks=False)
                except FileExistsError:
                    raise
                except OSError:
                    copy_archive(priv, cand)  # R3-F7: no hard links here; O_EXCL keeps it no-clobber
            except FileExistsError:
                if same_bytes(cand, raw):
                    return cand  # the same report is already kept under this name
                continue  # another report holds this name
            return cand
        raise OSError(errno.EEXIST, "no free archive name", path)
    finally:
        _quiet_unlink(priv)


def keep_limit():
    """D-AM-48: how many archives are kept; an integer >= 1 in SENTINEL_UNDELIVERED_KEEP, else 20."""
    try:
        n = int(os.environ.get(KEEP_ENV, ""))
    except ValueError:
        return DEFAULT_KEEP
    return n if n >= 1 else DEFAULT_KEEP


def list_archives(base):
    """[(mtime_ns, name)] of the archives in `base`, oldest first: exact names, regular files, never a symlink."""
    try:
        names = os.listdir(base)
    except OSError:
        return []
    found = []
    for name in names:
        if not ARCHIVE_RE.fullmatch(name):
            continue
        try:
            st = os.lstat(os.path.join(base, name))
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            found.append((st.st_mtime_ns, name))
    return sorted(found)


def prune(base, log, protect=()):
    """D-AM-48: keep at most `keep_limit()` archives, always. Removed first: unprotected archives, oldest first;
    then, if the count is still above the limit, the archives named in `protect` (made by this call), earliest made
    first, except the last one named (the archive of the report this very publish replaced). Each removal is named
    in drift.log before the unlink, and one that cannot be removed is named too."""
    limit = keep_limit()
    found = list_archives(base)
    present = {name for _, name in found}
    kept_last = list(protect)[-1:]  # the newest protected archive is never removed in this call
    prot = [n for n in dict.fromkeys(protect) if n in present and n not in kept_last]
    order = [name for _, name in found if name not in protect] + prot
    for name in order[: max(0, len(found) - limit)]:
        log("undelivered report archive pruned (limit %d): %s" % (limit, name))
        try:
            os.unlink(os.path.join(base, name))
        except FileNotFoundError:
            pass
        except OSError as e:
            log("undelivered report archive not removed (limit %d): %s: %s" % (limit, name, e.strerror or e))


def _same_inode(a, b):
    try:
        x, y = os.stat(a, follow_symlinks=False), os.stat(b, follow_symlinks=False)
    except OSError:
        return False
    return (x.st_dev, x.st_ino) == (y.st_dev, y.st_ino)


def _recover_one(base, name, log):
    """Archive then remove one leftover file; None when it is gone or stays (named in `log`), else the archive name."""
    path = os.path.join(base, name)
    try:
        kept = archive_file(base, path)
    except OSError as e:
        log("report leftover could not be kept and stays in place: %s: %s" % (name, e.strerror or e))
        return None
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as e:
        log("report leftover kept as %s but not removed: %s: %s" % (os.path.basename(kept), name, e.strerror or e))
    else:
        log("report leftover kept before it is removed: %s -> %s" % (name, os.path.basename(kept)))
    return os.path.basename(kept)


def recover_asides(base, log):
    """C-F2: `.REPORT-TO-SEND.aside.<pid>.<rand>` of a dead publish run may hold a report that arrived between its
    rename and its archive step: archive the content, then unlink; one that cannot be archived stays and is named.
    Returns the names of the archives made."""
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    made = []
    for name in names:
        m = ASIDE_RE.fullmatch(name)
        if m and pid_is_dead(int(m.group(1))):
            kept = _recover_one(base, name, log)
            if kept:
                made.append(kept)
    return made


def _stage_is_dead(path, pid):
    """R3-F4: a stage whose owner pid is dead; one without a pid in its name only when it is over an hour old."""
    if pid is not None:
        return pid_is_dead(int(pid))
    try:
        return time.time() - os.lstat(path).st_mtime > STAGE_OLD_SECONDS
    except OSError:
        return False


def recover_stages(base, log, skip=""):
    """C-F1: a staging file `.REPORT-TO-SEND.new.<pid>.<rand>` of a dead run (never `skip`, the one being published,
    and never a live run's: R3-F4). The same inode as REPORT-TO-SEND, or an empty file, is only unlinked (an empty
    one is named in `log`); any other is archived, then unlinked. Returns archive names."""
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    made = []
    for name in names:
        m = STAGE_RE.fullmatch(name)
        if name == skip or not m:
            continue
        path = os.path.join(base, name)
        if not _stage_is_dead(path, m.group(1)):
            continue
        if _same_inode(path, os.path.join(base, REPORT)):
            _quiet_unlink(path)
            continue
        try:
            empty = os.lstat(path).st_size == 0 and stat.S_ISREG(os.lstat(path).st_mode)
        except OSError:
            empty = False
        if empty:  # R4-F2: nothing to keep
            _quiet_unlink(path)
            log("empty report stage removed without an archive: %s" % name)
            continue
        kept = _recover_one(base, name, log)
        if kept:
            made.append(kept)
    return made


def _copy_into_slot(tmp, report, raw):
    """No hard links here: create the slot file exclusively (never a clobbering rename), with the temp file's mode."""
    mode = stat.S_IMODE(os.stat(tmp, follow_symlinks=False).st_mode)
    fd = os.open(report, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fchmod(f.fileno(), mode)
    except OSError:
        _quiet_unlink(report)
        raise


def place(tmp, report, raw):
    """Put the temp file into the EMPTY slot without clobbering: a hard link, else an exclusive copy. False when the
    slot is taken; OSError when it cannot be done at all."""
    try:
        os.link(tmp, report, follow_symlinks=False)
    except FileExistsError:
        return False
    except OSError:
        try:
            _copy_into_slot(tmp, report, raw)  # S-F1: a file system without hard links
        except FileExistsError:
            return False
    return True


def publish(base, tmpname, log):
    """Put the finished temp file `tmpname` in place of REPORT-TO-SEND without losing the report that waits there.
    Exit code 0 = published; otherwise the old report was NOT replaced and the new text is kept in the temp file or
    as an archive (named in drift.log). Order (D-AM-47): the old report is first kept as an archive (a hard link of
    the very inode); then it is renamed aside (atomic: from then on whatever sits in the slot is ours), the aside file
    is archived too when it is not the inode just kept, and the new report is linked into the now empty slot without
    clobbering. A file that appears in the slot in between (a restore of `delivered`) makes the loop archive it too.
    So the inode that leaves the slot is always archived first, by the process that removes it."""
    report = os.path.join(base, REPORT)
    tmp = os.path.join(base, tmpname)
    try:
        new = read_regular(tmp)
    except OSError as e:
        log("report not published: %s is not readable: %s" % (tmpname, e.strerror or e))
        return 1
    kept_names = recover_stages(base, log, skip=tmpname) + recover_asides(base, log)  # C-F1, C-F2
    made = bool(kept_names)
    rc = 1
    try:
        for _ in range(ARCHIVE_TRIES):
            try:
                placed = place(tmp, report, new)  # an empty slot: no clobbering rename
            except OSError as e:
                log("report not published: %s: %s" % (REPORT, e.strerror or e))
                return 1
            if placed:
                _quiet_unlink(tmp)
                rc = 0
                break
            try:
                old = read_regular(report)
            except FileNotFoundError:
                continue
            except OSError:
                # a symlink, fifo or unreadable file in the slot: it is not replaced; the new text is kept as an archive
                try:
                    kept = archive_file(base, tmp)
                except OSError as e:
                    log(
                        "report not published: %s cannot be read or replaced and %s could not be kept: %s"
                        % (REPORT, tmpname, e.strerror or e)
                    )
                    return 1
                made = True
                kept_names.append(os.path.basename(kept))
                _quiet_unlink(tmp)
                log(
                    "report not published, %s is not a regular file; the new report was kept as %s"
                    % (REPORT, os.path.basename(kept))
                )
                return 1
            if old != new:
                try:
                    kept = archive_file(base, report)
                except OSError as e:
                    log(
                        "report not published: the waiting report could not be kept (%s); the new text stays in %s"
                        % (e.strerror or e, tmpname)
                    )
                    return 1
                made = True
                kept_names.append(os.path.basename(kept))
                log("undelivered report kept before a new one replaces it: %s" % os.path.basename(kept))
            aside = _private(base, "aside")
            try:
                os.rename(report, aside)
            except FileNotFoundError:
                continue
            try:
                taken = read_regular(aside)
                if taken != new and not same_bytes(
                    os.path.join(base, ARCHIVE_PREFIX + hashlib.sha256(taken).hexdigest()),
                    taken,
                ):
                    kept = archive_file(base, aside)  # not the inode kept above: a report that arrived in between
                    made = True
                    kept_names.append(os.path.basename(kept))
                    log("undelivered report kept before a new one replaces it: %s" % os.path.basename(kept))
            except OSError as e:
                # cannot keep what was taken: put it back (never over a newer file) and leave the new text in the temp file
                try:
                    os.link(aside, report, follow_symlinks=False)
                    _quiet_unlink(aside)
                except OSError:
                    log(
                        "report not published: %s was set aside as %s and could not be put back"
                        % (REPORT, os.path.basename(aside))
                    )
                log(
                    "report not published: the waiting report could not be kept (%s); the new text stays in %s"
                    % (e.strerror or e, tmpname)
                )
                return 1
            _quiet_unlink(aside)
        else:
            log("report not published: %s kept changing; the new text stays in %s" % (REPORT, tmpname))
            return 1
        return rc
    finally:
        if made:
            prune(base, log, protect=kept_names)


def _drift_logger(base):
    def log(text):
        try:
            with open(os.path.join(base, "drift.log"), "a", encoding="utf-8") as f:
                f.write("%s %s\n" % (datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), text))
        except OSError as e:
            print("atlas: drift.log line not written: %s" % e, file=sys.stderr)

    return log


def main(argv):
    os.umask(0o027)
    if len(argv) != 4 or argv[1] != "publish" or "/" in argv[3]:
        print(
            "usage: reports.py publish <state dir> <temp name in that directory>",
            file=sys.stderr,
        )
        return 2
    base = os.path.abspath(argv[2])
    return publish(base, argv[3], _drift_logger(base))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
