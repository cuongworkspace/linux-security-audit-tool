"""Collect raw local filesystem evidence on GNU/Linux."""

import json
import os
import re
import stat
import subprocess
from collections import deque

from audit_linux.common.command_ids import (
    FS_SCAN_MOUNTS, FS_MOUNT_OPTIONS, FS_FIND_NOUSER, FS_FIND_NOGROUP,
    FS_FIND_WW_FILE, FS_FIND_WW_DIR, FS_FIND_SUID_SGID, FS_STAT,
    FS_FIND_SSH_DEFAULT, FS_FIND_SSH_GLOB, FS_FIND_SSH_DIR_CONFIGS,
    FS_INCLUDE_LINES, FS_READ_STAT, FS_CAT, FS_FIND_PROFILE_SCRIPTS,
)

_FIXED = ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/shells",
          "/etc/security/opasswd", "/etc/security/opasswd.old")
_SSH_BASE = "/etc/ssh"
_MAIN = "/etc/ssh/sshd_config"
_DROPINS = "/etc/ssh/sshd_config.d"
_PROFILES = ("/etc/profile", "/etc/login.defs")
_SCRIPTS = "/etc/profile.d"
_FILES_LINKS = ["(", "-type", "f", "-o", "-type", "l", ")"]
_INCLUDE_AWK = "tolower($0) ~ /^[[:blank:]]*include([[:blank:]=]|$)/"
_INCLUDE_PREFIX = re.compile(r"^[ \t]*include(?:[ \t]*=[ \t]*|[ \t]+|$)", re.I | re.ASCII)
_PRUNE = ["(", "-path", "*/containers/storage/*", "-o", "-path", "*/containerd/*",
          "-o", "-path", "*/kubelet/*", "-o", "-path", "/sys/*", "-o", "-path", "/snap/*",
          "-o", "-path", "/boot/efi/*", ")", "-prune", "-o"]
_SUID_FS = ("nfs", "proc", "smb", "vfat", "iso9660", "efivarfs", "selinuxfs")
_GENERAL_FS = _SUID_FS + ("cifs", "ncpfs")


def _run(command_id, args, errors, timeout, *, stdin=None):
    try:
        result = subprocess.run(args, capture_output=True, check=False, timeout=timeout,
                                stdin=stdin, env={**os.environ, "LC_ALL": "C", "LANGUAGE": "C"})
    except (subprocess.TimeoutExpired, OSError) as exc:
        errors.append(f"{command_id}: {exc}")
        return None
    if result.returncode != 0:
        errors.append(f"{command_id}: exit {result.returncode}")
    return result


class _Collection:
    """Per-call raw results and a cache of attempted commands, including exceptions."""

    def __init__(self, timeout):
        self.timeout = timeout
        self.errors = []
        self.attempted = set()
        self.data = dict.fromkeys((
            FS_SCAN_MOUNTS, FS_MOUNT_OPTIONS, FS_FIND_SSH_DEFAULT, FS_FIND_PROFILE_SCRIPTS,
            *(f"{FS_STAT}:{p}" for p in (*_FIXED, _MAIN, _DROPINS)),
            *(f"{FS_CAT}:{p}" for p in _PROFILES),
            *(f"{FS_READ_STAT}:{p}" for p in (_MAIN, *_PROFILES)),
            f"{FS_INCLUDE_LINES}:{_MAIN}",
        ))

    def run(self, key, args, *, stdin=None):
        if key not in self.attempted:
            self.data[key] = None
            self.attempted.add(key)
            self.data[key] = _run(key, args, self.errors, self.timeout, stdin=stdin)
        return self.data[key]

    def metadata(self, path):
        self.run(f"{FS_STAT}:{path}", ["stat", "-Lc", "%a %u %g %G", "--", path])

    def paths(self, key, args):
        """Only a complete successful -print0 response may schedule dependent commands."""
        result = self.run(key, args)
        if result is None or result.returncode or not result.stdout:
            return []
        records = result.stdout.split(b"\0")
        if records[-1] or any(not item.startswith(b"/") for item in records[:-1]):
            message = f"{key}: invalid NUL-delimited absolute path list"
            if message not in self.errors:
                self.errors.append(message)
            return []
        return [os.fsdecode(item) for item in records[:-1]]

    def read(self, path, source, args):
        """Read via verified stdin. Return identity only alongside a successful read."""
        key = f"{source}:{path}"
        self.data.setdefault(key, None)
        check = f"{FS_READ_STAT}:{path}"
        result = self.run(check, ["stat", "-L", "-c", "%d %i %F", "--", path])
        if result is None or result.returncode:
            return None
        try:
            device, inode, kind = result.stdout.rstrip(b"\n").split(None, 2)
            identity = (int(device), int(inode))
        except ValueError:
            self.errors.append(f"{check}: invalid device, inode or type")
            return None
        if kind not in (b"regular file", b"regular empty file"):
            self.errors.append(f"{check}: not a regular file")
            return None
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        except OSError as exc:
            self.errors.append(f"{key}: open: {exc}")
            return None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != identity:
                self.errors.append(f"{key}: fstat: regular file or identity mismatch")
                return None
            result = self.run(key, args, stdin=fd)
            if result is not None and result.returncode == 0:
                return identity, result.stdout
        except OSError as exc:
            self.errors.append(f"{key}: fstat: {exc}")
        finally:
            try:
                os.close(fd)
            except OSError as exc:
                self.errors.append(f"{key}: close: {exc}")
        return None


def _scan_mounts(c):
    result = c.run(FS_SCAN_MOUNTS, ["findmnt", "-D", "-k", "-J", "-l", "-o", "FSTYPE,TARGET,OPTIONS"])
    if result is None or result.returncode:
        return
    try:
        rows = json.loads(result.stdout)["filesystems"]
        if not isinstance(rows, list):
            raise ValueError("filesystems must be an array")
        by_target = {}
        for row in rows:
            target = row["target"]
            if not isinstance(target, str) or not target.startswith("/") or "\0" in target:
                raise ValueError("invalid mount target")
            os.fsencode(target)
            if row.get("children"):
                raise ValueError("unexpected nested entries in flat inventory")
            record = (row.get("fstype"), row.get("options"))
            if not all(isinstance(x, str) and x.strip() for x in record):
                record = None
            if target in by_target and by_target[target] != record:
                record = None
            by_target[target] = record
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        c.errors.append(f"{FS_SCAN_MOUNTS}: invalid mount inventory: {exc}")
        return

    for target, record in by_target.items():
        if record is None:
            c.errors.append(f"{FS_SCAN_MOUNTS}: incomplete or conflicting metadata for {target!r}")
            continue
        fstype, options = record
        excluded = any(target == d or target.startswith(d + "/") for d in ("/run", "/tmp", "/var/tmp"))
        if not excluded and not fstype.startswith(_GENERAL_FS):
            _scan_general(c, target)
        if (not target.startswith("/run/user/") and not fstype.startswith(_SUID_FS)
                and not {"noexec", "nosuid"}.intersection(options.split(","))):
            c.run(f"{FS_FIND_SUID_SGID}:{target}", ["find", target, "-xdev", "-type", "f", "(",
                   "-perm", "-4000", "-o", "-perm", "-2000", ")", "-print0"])


def _scan_general(c, target):
    base = ["find", target, "-xdev", *_PRUNE]
    for source, predicate in ((FS_FIND_NOUSER, "-nouser"), (FS_FIND_NOGROUP, "-nogroup")):
        c.run(f"{source}:{target}", [*base, "(", "-type", "f", "-o", "-type", "d", ")", predicate, "-print0"])
    c.run(f"{FS_FIND_WW_FILE}:{target}", [*base, "-type", "f", "-perm", "-0002", "-print0"])
    paths = c.paths(f"{FS_FIND_WW_DIR}:{target}", [*base, "-type", "d", "-perm", "-0002", "-print0"])
    for path in paths:
        c.metadata(path)


def _include_patterns(line):
    """Tokenize the supported sshd Include subset, retaining glob escapes for GNU find."""
    prefix = _INCLUDE_PREFIX.match(line)
    if not prefix or "\0" in line:
        raise ValueError("invalid Include line")
    text = line[prefix.end():]
    tokens, word = [], []
    quote = None
    started = False
    i = 0
    while i < len(text):
        ch = text[i]
        i += 1
        if ch == "\\":
            if i == len(text):
                raise ValueError("dangling escape")
            nxt = text[i]
            i += 1
            if nxt in " \t'\"\\":
                word.append(nxt)
            else:
                word.extend(("\\", nxt))
        elif quote:
            if ch == quote:
                quote = None
            else:
                word.append(ch)
        elif ch in "'\"":
            quote = ch
        elif ch in " \t":
            if started:
                tokens.append("".join(word))
            word, started = [], False
            continue
        elif ch == "#" and not started:
            break
        else:
            word.append(ch)
        started = True
    if quote:
        raise ValueError("unterminated quote")
    if started:
        tokens.append("".join(word))
    if not tokens:
        raise ValueError("missing Include path")
    return tokens


def _resolve_include(c, pattern):
    """Resolve components with observable find results. Only leaf parents are Include dirs."""
    if pattern.startswith("~") or any(x in pattern for x in ("\x60", "$(", "{", "}")):
        raise ValueError("unsupported Include expansion")
    dirs = ["/"] if pattern.startswith("/") else [_SSH_BASE]
    components = [part for part in pattern.split("/") if part]
    if not components or pattern.endswith("/") or components[-1] in (".", ".."):
        raise ValueError("Include expects a file pattern")
    for index, part in enumerate(components):
        if part in (".", ".."):
            if part == "..":
                dirs = [os.path.join(d, "..") for d in dirs]
            continue
        leaf = index == len(components) - 1
        filters = [] if part.startswith((".", "\\.")) else ["!", "-name", ".*"]
        if not leaf:
            filters += ["-xtype", "d"]
        matches = []
        for directory in dirs:
            if leaf:
                c.metadata(directory)
                if part == "*.conf":
                    c.paths(f"{FS_FIND_SSH_DIR_CONFIGS}:{directory}",
                            ["find", "-H", directory, "-maxdepth", "1", *_FILES_LINKS, "-name", "*.conf", "-print0"])
            suffix = json.dumps([directory, part, filters], ensure_ascii=True, separators=(",", ":"))
            key = f"{FS_FIND_SSH_GLOB}:{suffix}"
            matches.extend(c.paths(key, ["find", "-H", directory, "-mindepth", "1", "-maxdepth", "1",
                                         *filters, "-name", part, "-print0"]))
        dirs = matches
    return dirs


def _ssh_configs(c):
    c.metadata(_MAIN)
    c.metadata(_DROPINS)
    defaults = c.paths(FS_FIND_SSH_DEFAULT, ["find", "-H", _DROPINS, "-xdev", *_FILES_LINKS,
                                              "-name", "*.conf", "-print0"])
    pending = deque([_MAIN, *defaults])
    paths_seen, expanded = set(), set()
    while pending:
        path = pending.popleft()
        if path in paths_seen:
            continue
        paths_seen.add(path)
        c.metadata(path)
        read = c.read(path, FS_INCLUDE_LINES, ["awk", _INCLUDE_AWK])
        if read is None or read in expanded:
            continue
        expanded.add(read)  # (device/inode, raw Include text); each alias still has its own raw read.
        for number, line in enumerate(read[1].split(b"\n"), 1):
            if not line:
                continue
            try:
                patterns = _include_patterns(os.fsdecode(line.removesuffix(b"\r")))
            except ValueError as exc:
                c.errors.append(f"{FS_INCLUDE_LINES}:{path}: output line {number}: {exc}")
                continue
            for pattern in patterns:
                try:
                    pending.extend(_resolve_include(c, pattern))
                except ValueError as exc:
                    c.errors.append(f"{FS_INCLUDE_LINES}:{path}: output line {number}: {exc}")


def collect_filesystem(*, timeout=30):
    """Collect filesystem sources sequentially and retain raw results for coverage checks."""
    c = _Collection(timeout)
    for path in _FIXED:
        c.metadata(path)
    _scan_mounts(c)
    c.run(FS_MOUNT_OPTIONS, ["findmnt", "-k", "-J", "-l", "-o", "TARGET,OPTIONS"])
    _ssh_configs(c)
    scripts = c.paths(FS_FIND_PROFILE_SCRIPTS, ["find", "-H", _SCRIPTS, "-maxdepth", "1",
                                                *_FILES_LINKS, "-name", "*.sh", "-print0"])
    for path in dict.fromkeys((*_PROFILES, *scripts)):
        c.read(path, FS_CAT, ["cat"])
    if all(r is None or r.returncode != 0 for r in c.data.values()):
        status = "error"
    elif c.errors:
        status = "partial"
    else:
        status = "success"
    return {"status": status, "data": c.data, "error": c.errors}
