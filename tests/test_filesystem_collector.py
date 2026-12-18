"""Filesystem Collector contract tests. Run with python3 -m unittest -v test_filesystem_collector."""
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from audit_linux.collectors import filesystem_collector as fs

MAIN, DROP = "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d"
PROFILE, LOGIN, SCRIPTS = "/etc/profile", "/etc/login.defs", "/etc/profile.d"
FIXED = ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/shells",
         "/etc/security/opasswd", "/etc/security/opasswd.old")
LINKS = ["(", "-type", "f", "-o", "-type", "l", ")"]
PRUNE = ["(", "-path", "*/containers/storage/*", "-o", "-path", "*/containerd/*",
         "-o", "-path", "*/kubelet/*", "-o", "-path", "/sys/*", "-o", "-path", "/snap/*",
         "-o", "-path", "/boot/efi/*", ")", "-prune", "-o"]
AWK = ["awk", "tolower($0) ~ /^[[:blank:]]*include([[:blank:]=]|$)/"]
TIMEOUT = 13


def nul(*paths):
    return b"".join(os.fsencode(p) + b"\0" for p in paths)


def row(path, kind="ext4", options="rw"):
    return {"target": path, "fstype": kind, "options": options}


def inventory(rows):
    return json.dumps({"filesystems": rows}).encode()


@dataclass
class Call:
    args: list
    output: bytes = b""
    rc: int = 0
    stderr: bytes = b""
    exc: Exception = None
    reader: str = None


class Scenario:
    """Explicit expected commands, dependency skips, bytes, errors and descriptor lifetimes."""

    def __init__(self, rows=None, general=("/",), suid=("/",)):
        self.calls, self.reserved, self.inodes = {}, set(), {}
        self.handles, self.opened, self.verified, self.closed = {}, [], [], []
        self.no_open, self.open_errors, self.fstat_errors, self.fd_changes = set(), {}, {}, {}
        self.extra_errors = []
        for path in (*FIXED, MAIN, DROP):
            self.metadata(path)
        self.add("scan_mounts", ["findmnt", "-D", "-k", "-J", "-l", "-o", "FSTYPE,TARGET,OPTIONS"],
                 inventory([row("/")] if rows is None else rows))
        self.add("mount_options", ["findmnt", "-k", "-J", "-l", "-o", "TARGET,OPTIONS"],
                 inventory([{"target": "/", "options": "rw"}]))
        for path in general:
            self.scan(path)
        for path in suid:
            self.add("find_suid_sgid:" + path, ["find", path, "-xdev", "-type", "f", "(",
                     "-perm", "-4000", "-o", "-perm", "-2000", ")", "-print0"])
        self.add("find_ssh_default", ["find", "-H", DROP, "-xdev", *LINKS, "-name", "*.conf", "-print0"])
        self.add("find_profile_scripts", ["find", "-H", SCRIPTS, "-maxdepth", "1", *LINKS,
                                           "-name", "*.sh", "-print0"])
        self.reader(MAIN, ssh=True)
        self.reader(PROFILE)
        self.reader(LOGIN)

    def add(self, key, args, output=b"", reader=None):
        self.calls[key] = Call(args, output, reader=reader)
        self.reserved.add(key)
        return key

    def metadata(self, path, output=b"644 0 0 root\n"):
        return self.add("stat:" + path, ["stat", "-Lc", "%a %u %g %G", "--", path], output)

    def reader(self, path, output=b"", *, ssh=False, inode=None, filetype="regular file"):
        if ssh:
            self.metadata(path)
        self.inodes[path] = inode if inode is not None else 100 + len(self.inodes)
        raw = f"1 {self.inodes[path]} {filetype}\n".encode()
        self.add("read_stat:" + path, ["stat", "-L", "-c", "%d %i %F", "--", path], raw)
        return self.add(("include_lines:" if ssh else "cat:") + path, AWK if ssh else ["cat"], output, path)

    def scan(self, path):
        base = ["find", path, "-xdev", *PRUNE]
        for name in ("nouser", "nogroup"):
            self.add(f"find_{name}:{path}", [*base, "(", "-type", "f", "-o", "-type", "d", ")",
                                              "-" + name, "-print0"])
        for kind, name in (("d", "dir"), ("f", "file")):
            self.add(f"find_ww_{name}:{path}", [*base, "-type", kind, "-perm", "-0002", "-print0"])

    def glob(self, directory, component, *matches, leaf=True):
        filters = [] if component.startswith(".") else ["!", "-name", ".*"]
        if leaf:
            self.metadata(directory)
            if component == "*.conf":
                self.add("find_ssh_dir_configs:" + directory,
                         ["find", "-H", directory, "-maxdepth", "1", *LINKS, "-name", "*.conf", "-print0"],
                         nul(*matches))
        else:
            filters += ["-xtype", "d"]
        suffix = json.dumps([directory, component, filters], separators=(",", ":"))
        return self.add("find_ssh_glob:" + suffix, ["find", "-H", directory, "-mindepth", "1",
                        "-maxdepth", "1", *filters, "-name", component, "-print0"], nul(*matches))

    def out(self, key, payload):
        self.calls[key].output = payload

    def fail(self, key, rc=1, stderr=b"failure\n", *, exc=None, output=b""):
        c = self.calls[key]
        c.rc, c.stderr, c.exc, c.output = rc, stderr, exc, output

    def skip_read(self, path, *, ssh=False, stage="stat"):
        self.calls.pop(("include_lines:" if ssh else "cat:") + path)
        if stage == "stat":
            self.no_open.add(path)

    def run(self, status, case=None):
        t = case if case is not None else unittest.TestCase()
        emitted, tried, observed = {}, set(), {}
        signature = {(tuple(c.args), c.reader): key for key, c in self.calls.items()}
        t.assertEqual(len(signature), len(self.calls))
        expected_open = {k[10:] for k in self.calls if k.startswith("read_stat:")} - self.no_open
        expected_fstat = expected_open - self.open_errors.keys()

        def fake_open(path, flags):
            t.assertIn(path, expected_open)
            t.assertNotIn(path, self.opened)
            t.assertEqual(flags, os.O_RDONLY | os.O_NONBLOCK)
            t.assertIn("read_stat:" + path, tried)
            self.opened.append(path)
            if path in self.open_errors:
                raise self.open_errors[path]
            fd = len(self.opened) + 3
            self.handles[fd] = path
            return fd

        def fake_fstat(fd):
            path = self.handles[fd]
            t.assertNotIn(path, self.verified)
            self.verified.append(path)
            if path in self.fstat_errors:
                raise self.fstat_errors[path]
            dev, ino, mode = self.fd_changes.get(path, (1, self.inodes[path], stat.S_IFREG))
            return SimpleNamespace(st_mode=mode, st_dev=dev, st_ino=ino)

        def fake_close(fd):
            self.closed.append(self.handles.pop(fd))

        def fake_run(args, **kwargs):
            t.assertIsInstance(args, list)
            t.assertEqual(set(kwargs), {"stdin", "env", "capture_output", "check", "timeout"})
            t.assertIs(kwargs["capture_output"], True)
            t.assertIs(kwargs["check"], False)
            t.assertEqual(kwargs["timeout"], TIMEOUT)
            t.assertEqual(kwargs["env"], {**os.environ, "LC_ALL": "C", "LANGUAGE": "C"})
            t.assertEqual(os.environ["LANGUAGE"], "vi_VN")
            path = self.handles[kwargs["stdin"]] if kwargs["stdin"] is not None else None
            if path is not None:
                t.assertIn(path, self.verified)
            sig = (tuple(args), path)
            t.assertIn(sig, signature, f"unexpected command: {sig!r}")
            key = signature[sig]
            t.assertNotIn(key, tried)
            tried.add(key)
            call = self.calls[key]
            if call.exc:
                raise call.exc
            cp = subprocess.CompletedProcess(args.copy(), call.rc, call.output, call.stderr)
            emitted[key] = cp
            observed[key] = (tuple(cp.args), cp.returncode, cp.stdout, cp.stderr)
            return cp

        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {"LANGUAGE": "vi_VN", "LC_ALL": "POSIX"}))
            for target, fn in (("subprocess.run", fake_run), ("os.open", fake_open),
                               ("os.fstat", fake_fstat), ("os.close", fake_close)):
                stack.enter_context(patch("audit_linux.collectors.filesystem_collector." + target, fn))
            result = fs.collect_filesystem(timeout=TIMEOUT)
            t.assertEqual((os.environ["LC_ALL"], os.environ["LANGUAGE"]), ("POSIX", "vi_VN"))
        t.assertEqual(set(result), {"status", "data", "error"})
        t.assertEqual(result["status"], status)
        t.assertIsInstance(result["data"], dict)
        t.assertEqual(set(result["data"]), self.reserved)
        t.assertEqual(tried, set(self.calls))
        t.assertCountEqual(self.opened, expected_open)
        t.assertCountEqual(self.verified, expected_fstat)
        t.assertCountEqual(self.closed, expected_fstat)
        t.assertFalse(self.handles)
        for key, cp in result["data"].items():
            t.assertIs(cp, emitted.get(key))
            if cp is not None:
                t.assertIsInstance(cp, subprocess.CompletedProcess)
                t.assertEqual((tuple(cp.args), cp.returncode, cp.stdout, cp.stderr), observed[key])
                t.assertIsInstance(cp.stdout, bytes)
                t.assertIsInstance(cp.stderr, bytes)
        expected = [k + ": " for k, c in self.calls.items() if c.exc or c.rc] + self.extra_errors
        errors = list(result["error"])
        t.assertIsInstance(result["error"], list)
        for prefix in expected:
            message = next((msg for msg in errors if msg.startswith(prefix)), None)
            t.assertIsNotNone(message, f"missing error {prefix!r} in {errors!r}")
            errors.remove(message)
        t.assertEqual(errors, [])
        return result


def timeout():
    return subprocess.TimeoutExpired(["fixture"], TIMEOUT)


class ContractTests(unittest.TestCase):
    def fixed_failure(self, path, **failure):
        s = Scenario()
        s.fail("stat:" + path, **failure)
        return s.run("partial", self)

    def test_F01(self):
        Scenario().run("success", self)

    def test_F02(self):
        self.fixed_failure("/etc/shells", stderr=b"No such file or directory")

    def test_F03(self):
        self.fixed_failure("/etc/security/opasswd.old", stderr=b"No such file or directory")

    def test_F04(self):
        self.fixed_failure("/etc/shadow", stderr=b"Permission denied")

    def test_F05(self):
        self.fixed_failure("/etc/gshadow", exc=timeout())

    def test_F06(self):
        self.fixed_failure("/etc/group", exc=OSError("fixture stat"))

    def test_F07(self):
        Scenario([row("/home")], ["/home"], ["/home"]).run("success", self)

    def test_F08(self):
        s = Scenario(general=[], suid=[])
        s.fail("scan_mounts", output=inventory([row("/")]))
        s.run("partial", self)

    def test_F09(self):
        for raw in (b"{", b"", b'{"missing":[]}', inventory([{}]), inventory([row("relative")])):
            with self.subTest(raw=raw):
                s = Scenario(general=[], suid=[])
                s.out("scan_mounts", raw)
                s.extra_errors.append("scan_mounts: invalid mount inventory")
                s.run("partial", self)

    def test_F10(self):
        paths = ["/run", "/run/user/1000", "/tmp", "/tmp/a", "/var/tmp", "/var/tmp/a"]
        kinds = ["nfs4", "proc", "cifs", "smb3", "vfat", "iso9660", "efivarfs", "selinuxfs", "ncpfs"]
        rows = [row(p, options="nosuid") for p in paths] + [row("/m/" + k, k, "noexec") for k in kinds]
        Scenario([row("/"), *rows]).run("success", self)

    def test_F11(self):
        valid = ["/runtime", "/var/tmp2", "/tmp2"]
        Scenario([row(p) for p in valid], valid, valid).run("success", self)

    def test_F12(self):
        rows = [row("/a", options="rw,nosuid"), row("/b", options="noexec,rw"),
                row("/c", options="rw,nosuidish,x-noexec")]
        Scenario(rows, ["/a", "/b", "/c"], ["/c"]).run("success", self)

    def test_F13(self):
        rows = [row("/run"), row("/tmp"), row("/run/user/1"), row("/c", "cifs"), row("/n", "nfs4")]
        Scenario(rows, [], ["/run", "/tmp", "/c"]).run("success", self)

    def test_F14(self):
        Scenario([row("/"), row("/")]).run("success", self)

    def test_F15(self):
        s = Scenario([row("/"), row("/bad"), row("/bad", options="noexec"), row("/bad")])
        s.extra_errors.append("scan_mounts: incomplete or conflicting metadata for '/bad'")
        s.run("partial", self)

    def test_F16(self):
        Scenario().run("success", self)

    def test_F17(self):
        paths = ["/", "/home", "/var"]
        Scenario([row(p) for p in paths], paths, paths).run("success", self)

    def test_F18(self):
        r = Scenario().run("success", self)
        self.assertEqual(r["data"]["find_nouser:/"].stdout, b"")

    def test_F19(self):
        s = Scenario()
        s.out("find_nouser:/", nul("/lost owner"))
        s.out("find_nogroup:/", nul("/lost group"))
        s.run("success", self)

    def directories(self, *paths, mode=b"777 0 0 root\n"):
        s = Scenario()
        s.out("find_ww_dir:/", nul(*paths))
        for path in paths:
            s.metadata(os.fsdecode(path), mode)
        return s.run("success", self)

    def test_F20(self):
        self.directories("/public", "/shared")

    def test_F21(self):
        self.directories("/sticky", mode=b"1777 0 0 root\n")

    def test_F22(self):
        s = Scenario()
        s.out("find_suid_sgid:/", nul("/fixture/both-bits"))
        s.run("success", self)

    def test_F23(self):
        paths = ["/", "/var", "/home"]
        s = Scenario([row(p) for p in paths], paths, paths)
        s.fail("find_nouser:/var", exc=timeout())
        s.run("partial", self)

    def test_F24(self):
        s = Scenario()
        s.fail("find_nouser:/", output=nul("/partial"), stderr=b"read error")
        s.run("partial", self)

    def test_F25(self):
        s = Scenario()
        s.fail("find_ww_dir:/", output=nul("/must-not-stat"))
        s.run("partial", self)

    def test_F26(self):
        self.directories("/path with space", "/a\nb")

    def test_F27(self):
        self.directories(b"/legacy-\xff")

    def test_F28(self):
        for raw in (b"/tail", b"/good\0\0", b"/good\0relative\0", b"\0"):
            with self.subTest(raw=raw):
                s = Scenario()
                s.out("find_ww_dir:/", raw)
                s.extra_errors.append("find_ww_dir:/: invalid NUL")
                s.run("partial", self)

    def test_F29(self):
        Scenario().run("success", self)

    def test_F30(self):
        s = Scenario()
        s.out("include_lines:" + MAIN, b"Include /opt/one\n")
        s.glob("/", "opt", "/opt", leaf=False)
        s.glob("/opt", "one", "/opt/one")
        s.reader("/opt/one", ssh=True)
        s.run("success", self)

    def test_F31(self):
        s = Scenario()
        s.out("include_lines:" + MAIN, b"include custom/nested\n")
        s.glob("/etc/ssh", "custom", "/etc/ssh/custom", leaf=False)
        s.glob("/etc/ssh/custom", "nested", "/etc/ssh/custom/nested")
        s.reader("/etc/ssh/custom/nested", ssh=True)
        s.run("success", self)

    def test_F32(self):
        for line in (b"Include=one", b" INclUDE = one"):
            with self.subTest(line=line):
                s = Scenario()
                s.out("include_lines:" + MAIN, line)
                s.glob("/etc/ssh", "one", "/etc/ssh/one")
                s.reader("/etc/ssh/one", ssh=True)
                s.run("success", self)

    def test_F33(self):
        s = Scenario()
        s.out("include_lines:" + MAIN, b"Include one two # ignore this\n")
        for name in ("one", "two"):
            path = "/etc/ssh/" + name
            s.glob("/etc/ssh", name, path)
            s.reader(path, ssh=True)
        s.run("success", self)

    def test_F34(self):
        for arg in (b'"with space"', b"'with space'", br"with\ space"):
            with self.subTest(arg=arg):
                s = Scenario()
                s.out("include_lines:" + MAIN, b"Include " + arg)
                s.glob("/etc/ssh", "with space", "/etc/ssh/with space")
                s.reader("/etc/ssh/with space", ssh=True)
                s.run("success", self)

    def test_F35(self):
        s = Scenario()
        files = ["/etc/ssh/a.conf", "/etc/ssh/b.conf"]
        s.out("include_lines:" + MAIN, b"Include *.conf")
        s.glob("/etc/ssh", "*.conf", *files)
        for path in files:
            s.reader(path, ssh=True)
        s.run("success", self)

    def test_F36(self):
        s = Scenario()
        s.out("include_lines:" + MAIN, b"Include missing*")
        s.glob("/etc/ssh", "missing*")
        s.run("success", self)

    def test_F37(self):
        s = Scenario()
        s.out("include_lines:" + MAIN, b"Include d*/v?/file")
        parents = ["/etc/ssh/d1", "/etc/ssh/d2"]
        s.glob("/etc/ssh", "d*", *parents, leaf=False)
        for parent in parents:
            subdir = parent + "/v1"
            s.glob(parent, "v?", subdir, leaf=False)
            s.glob(subdir, "file", subdir + "/file")
            s.reader(subdir + "/file", ssh=True)
        s.run("success", self)

    def test_F38(self):
        s = Scenario()
        source = MAIN
        for name in ("a", "b", "c"):
            path = "/etc/ssh/" + name
            s.out("include_lines:" + source, ("Include " + name).encode())
            s.glob("/etc/ssh", name, path)
            s.reader(path, ssh=True)
            source = path
        s.run("success", self)

    def test_F39(self):
        s = Scenario()
        path = DROP + "/a.conf"
        s.out("find_ssh_default", nul(path, path))
        s.out("include_lines:" + MAIN, b"Include sshd_config.d/a.conf sshd_config.d/a.conf")
        s.glob("/etc/ssh", "sshd_config.d", DROP, leaf=False)
        s.glob(DROP, "a.conf", path)
        s.reader(path, ssh=True)
        s.run("success", self)

    def test_F40(self):
        s = Scenario()
        path = "/etc/ssh/other"
        s.out("include_lines:" + MAIN, b"Include other")
        s.glob("/etc/ssh", "other", path)
        s.reader(path, b"Include sshd_config", ssh=True)
        s.glob("/etc/ssh", "sshd_config", MAIN)
        s.run("success", self)

    def test_F41(self):
        s = Scenario()
        a, b = DROP + "/a.conf", DROP + "/b.conf"
        s.out("find_ssh_default", nul(a, b))
        for path in (a, b):
            s.reader(path, b"Include other", ssh=True, inode=909)
        s.glob("/etc/ssh", "other")
        s.run("success", self)

    def test_F42(self):
        s = Scenario()
        path = DROP + "/gone.conf"
        s.out("find_ssh_default", nul(path))
        s.reader(path, ssh=True)
        s.fail("stat:" + path, stderr=b"No such file")
        s.fail("read_stat:" + path, stderr=b"No such file")
        s.skip_read(path, ssh=True)
        s.run("partial", self)

    def test_F43(self):
        for arg in (b'"unclosed', b"", b"~/outside", b"$(unknown)", b"trailing\\"):
            with self.subTest(arg=arg):
                s = Scenario()
                s.out("include_lines:" + MAIN, b"Include " + arg + b"\nInclude valid")
                s.extra_errors.append("include_lines:" + MAIN + ": output line 1:")
                s.glob("/etc/ssh", "valid")
                s.run("partial", self)

    def test_F44(self):
        s = Scenario()
        s.out("include_lines:" + MAIN, b"Include d*")
        key = s.glob("/etc/ssh", "d*")
        s.fail(key, stderr=b"Permission denied", output=nul("/etc/ssh/partial"))
        s.run("partial", self)

    def test_F45(self):
        s = Scenario()
        s.out("include_lines:" + MAIN, b"Include a* b*")
        for pattern in ("a*", "b*"):
            path = "/etc/ssh/" + pattern[0]
            s.glob("/etc/ssh", pattern, path)
            s.reader(path, ssh=True)
        s.run("success", self)

    def test_F46(self):
        Scenario().run("success", self)

    def test_F47(self):
        s = Scenario()
        s.reader(PROFILE, filetype="regular empty file")
        s.run("success", self)

    def wrong_type(self, kind):
        s = Scenario()
        s.reader(PROFILE, filetype=kind)
        s.skip_read(PROFILE)
        s.extra_errors.append("read_stat:" + PROFILE + ": not a regular file")
        s.run("partial", self)

    def test_F48(self):
        for kind in ("fifo", "socket", "character special file"):
            with self.subTest(kind=kind):
                self.wrong_type(kind)

    def test_F49(self):
        self.wrong_type("directory")

    def test_F50(self):
        s = Scenario()
        s.open_errors[PROFILE] = PermissionError("fixture")
        s.skip_read(PROFILE, stage="open")
        s.extra_errors.append("cat:" + PROFILE + ": open:")
        s.run("partial", self)

    def test_F51(self):
        s = Scenario()
        s.fstat_errors[PROFILE] = OSError("fixture")
        s.skip_read(PROFILE, stage="fstat")
        s.extra_errors.append("cat:" + PROFILE + ": fstat:")
        s.run("partial", self)

    def mismatch(self, dev, ino, mode):
        s = Scenario()
        s.fd_changes[PROFILE] = (dev, ino or s.inodes[PROFILE], mode)
        s.skip_read(PROFILE, stage="fstat")
        s.extra_errors.append("cat:" + PROFILE + ": fstat:")
        s.run("partial", self)

    def test_F52(self):
        self.mismatch(2, None, stat.S_IFREG)

    def test_F53(self):
        self.mismatch(1, 9000, stat.S_IFREG)

    def test_F54(self):
        self.mismatch(1, None, stat.S_IFIFO)

    def test_F55(self):
        for key in ("cat:" + PROFILE, "include_lines:" + MAIN):
            with self.subTest(key=key):
                s = Scenario()
                s.fail(key, exc=timeout())
                s.run("partial", self)

    def test_F56(self):
        for key in ("cat:" + PROFILE, "include_lines:" + MAIN):
            with self.subTest(key=key):
                s = Scenario()
                s.fail(key, output=b"partial stdout")
                s.run("partial", self)

    def test_F57(self):
        s = Scenario()
        s.out("cat:" + PROFILE, b"# profile\numask 022\n")
        s.out("cat:" + LOGIN, b"UMASK\t077\n")
        s.run("success", self)

    def test_F58(self):
        r = Scenario().run("success", self)
        self.assertEqual(r["data"]["find_profile_scripts"].stdout, b"")

    def scripts(self, *names):
        s = Scenario()
        paths = [SCRIPTS + "/" + name for name in names]
        s.out("find_profile_scripts", nul(*paths))
        for path in paths:
            s.reader(path, b"# fixture\n")
        return s, paths

    def test_F59(self):
        s, paths = self.scripts("a.sh", "b c.sh", "d\ne.sh")
        s.run("success", self)

    def test_F60(self):
        s, paths = self.scripts("a.sh", "b.sh")
        s.fail("read_stat:" + paths[0], stderr=b"Permission denied")
        s.skip_read(paths[0])
        s.run("partial", self)

    def test_F61(self):
        s, paths = self.scripts("a.sh")
        s.out("cat:" + paths[0], b"umask u=rwx,g=rx,o=\n")
        s.run("success", self)

    def test_F62(self):
        s, paths = self.scripts("never-execute.sh")
        s.out("cat:" + paths[0], b"touch marker\numask 077\n")
        s.run("success", self)

    def test_F63(self):
        s, paths = self.scripts("all.sh")
        s.out("find_ww_dir:/", nul("/shared"))
        s.metadata("/shared")
        s.out("find_ssh_default", nul(DROP + "/example.conf"))
        s.reader(DROP + "/example.conf", ssh=True)
        s.run("success", self)

    def test_F64(self):
        s = Scenario()
        s.fail("find_profile_scripts", exc=OSError("no find"))
        s.run("partial", self)

    def failed_groups(self, successes=()):
        s = Scenario(general=[], suid=[])
        s.skip_read(MAIN, ssh=True)
        for path in (PROFILE, LOGIN):
            s.skip_read(path)
        for key in s.calls:
            if key not in successes:
                s.fail(key, stderr=b"fixture failure")
        return s

    def test_F65(self):
        self.failed_groups().run("error", self)

    def test_F66(self):
        self.failed_groups({"mount_options"}).run("partial", self)

    def test_F67(self):
        s = Scenario()
        s.calls["find_ww_dir:/"].stderr = b"warning only"
        s.run("success", self)

    def test_F68(self):
        s = Scenario()
        s.fail("find_profile_scripts", rc=7, output=nul("/etc/profile.d/partial.sh"))
        s.run("partial", self)

    def test_F69(self):
        Scenario([], [], []).run("success", self)

    def test_F70(self):
        Scenario().run("success", self)


class AdditionalContractTests(unittest.TestCase):
    def test_unparseable_read_stat(self):
        s = Scenario()
        s.out("read_stat:" + MAIN, b"unusable")
        s.skip_read(MAIN, ssh=True)
        s.extra_errors.append("read_stat:" + MAIN + ": invalid device")
        s.run("partial", self)

    def test_failed_default_and_bad_include_do_not_cancel_other_sources(self):
        s = Scenario()
        s.fail("find_ssh_default", exc=timeout())
        s.out("include_lines:" + MAIN, b"Include ~/unsupported good")
        s.extra_errors.append("include_lines:" + MAIN + ": output line 1:")
        s.glob("/etc/ssh", "good", "/etc/ssh/good")
        s.reader("/etc/ssh/good", ssh=True)
        s.run("partial", self)

    def test_same_component_intermediate_and_leaf(self):
        s = Scenario()
        s.out("include_lines:" + MAIN, b"Include entry/child entry")
        s.glob("/etc/ssh", "entry", leaf=False)
        s.glob("/etc/ssh", "entry", "/etc/ssh/entry")
        s.reader("/etc/ssh/entry", ssh=True)
        s.run("success", self)

    def test_missing_mount_metadata_is_local_to_known_target(self):
        s = Scenario([row("/"), {"target": "/bad", "options": "rw"}])
        s.extra_errors.append("scan_mounts: incomplete or conflicting metadata for '/bad'")
        s.run("partial", self)

    def test_mount_options_independent_failure(self):
        s = Scenario()
        s.fail("mount_options", exc=timeout())
        s.run("partial", self)


class NativeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def test_gnu_find_prune_and_byte_exact_names(self):
        target = str(self.base)
        names = [b"sticky with space", b"line\nbreak", b"old-\xff"]
        for name in names:
            d = os.path.join(os.fsencode(target), name)
            os.mkdir(d)
            os.chmod(d, 0o1777)
        public = self.base / "public file"
        public.touch()
        public.chmod(0o666)
        for folder in ("containers/storage", "containerd", "kubelet"):
            hidden = self.base / folder / "pruned"
            hidden.mkdir(parents=True)
            hidden.chmod(0o777)
            (hidden / "file").touch()
            (hidden / "file").chmod(0o666)
        c = fs._Collection(5)
        fs._scan_general(c, target)
        self.assertEqual(c.errors, [])
        dirs = [os.path.join(os.fsencode(target), name) for name in names]
        self.assertCountEqual(c.data["find_ww_dir:" + target].stdout.split(b"\0"), [*dirs, b""])
        self.assertEqual(c.data["find_ww_file:" + target].stdout, nul(public))
        for d in dirs:
            self.assertTrue(c.data["stat:" + os.fsdecode(d)].stdout.startswith(b"1777 "))

    def test_safe_read_link_empty_fifo_and_directory(self):
        target = self.base / "raw"
        target.write_bytes(b"\xfftext\0\n")
        link = self.base / "alias"
        link.symlink_to(target)
        empty = self.base / "empty"
        empty.touch()
        fifo = self.base / "fifo"
        os.mkfifo(fifo)
        for path, expected in ((link, target.read_bytes()), (empty, b""), (fifo, None),
                               (self.base, None)):
            with self.subTest(path=path):
                c = fs._Collection(3)
                c.read(str(path), fs.FS_CAT, ["cat"])
                cp = c.data["cat:" + str(path)]
                self.assertEqual(cp.stdout if cp is not None else None, expected)
                self.assertEqual(len(c.errors), int(expected is None))
                if path == empty:
                    self.assertIn(b"regular empty file", c.data["read_stat:" + str(path)].stdout)

    def test_socket_inode_fixture(self):
        # A socket-type inode suffices to test classification. No listener is needed.
        path = self.base / "socket"
        os.mknod(path, stat.S_IFSOCK | 0o600)
        c = fs._Collection(3)
        c.read(str(path), fs.FS_CAT, ["cat"])
        self.assertIn(b"socket", c.data["read_stat:" + str(path)].stdout)
        self.assertIsNone(c.data["cat:" + str(path)])
        self.assertEqual(len(c.errors), 1)

    def test_path_replacement_between_stat_and_open(self):
        real_open = os.open
        for kind in ("regular", "fifo"):
            with self.subTest(kind=kind):
                target = self.base / ("old-" + kind)
                replacement = self.base / ("new-" + kind)
                target.write_text("original")
                if kind == "regular":
                    replacement.write_text("replacement")
                else:
                    os.mkfifo(replacement)
                opened = []
                def swap_then_open(path, flags):
                    os.replace(replacement, path)
                    fd = real_open(path, flags)
                    opened.append(fd)
                    return fd
                c = fs._Collection(3)
                with patch.object(fs.os, "open", swap_then_open):
                    c.read(str(target), fs.FS_CAT, ["cat"])
                self.assertIsNone(c.data["cat:" + str(target)])
                self.assertEqual(len(c.errors), 1)
                self.assertIn("fstat", c.errors[0])
                self.assertEqual(len(opened), 1)
                with self.assertRaises(OSError):
                    os.fstat(opened[0])

    def test_public_entry_point_fixture(self):
        # Only the two mount inventories are supplied by the test. Other subprocesses are real.
        # Place the artificial mount outside /run and /tmp so the general filter selects it.
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
            tree = Path(temp).resolve()
            if any(tree == Path(p) or Path(p) in tree.parents for p in ("/tmp", "/run", "/var/tmp")):
                self.skipTest("run this fixture from a workspace outside the general mount exclusions")
            ssh, scripts = tree / "ssh", tree / "profile.d"
            drop = ssh / "sshd_config.d"
            drop.mkdir(parents=True)
            scripts.mkdir()
            main = ssh / "sshd_config"
            child = drop / "a.conf"
            main.write_text("Include sshd_config.d/*.conf\n")
            child.write_text("include sshd_config\n")
            alias = drop / "link.conf"
            alias.symlink_to(child)
            marker = tree / "must-not-exist"
            script = scripts / "side effect.sh"
            script.write_text(f"touch '{marker}'\numask u=rwx,g=rx,o=\n")
            fixed = tree / "meta"
            fixed.touch()
            profile, login = tree / "profile", tree / "login.defs"
            profile.write_bytes(b"umask 077\n")
            login.touch()
            both_bits = tree / "empty-non-executable"
            both_bits.touch()
            both_bits.chmod(0o6600)
            public = tree / "sticky"
            public.mkdir()
            public.chmod(0o1777)
            run_real = subprocess.run
            def run(args, **kwargs):
                if args[0] == "findmnt":
                    rows = [row(str(tree))] if "-D" in args else [{"target": "/", "options": "rw"}]
                    return subprocess.CompletedProcess(args, 0, inventory(rows), b"")
                return run_real(args, **kwargs)
            settings = dict(_FIXED=(str(fixed),), _MAIN=str(main), _SSH_BASE=str(ssh),
                            _DROPINS=str(drop), _PROFILES=(str(profile), str(login)), _SCRIPTS=str(scripts))
            with patch.multiple(fs, **settings), patch.object(fs.subprocess, "run", run):
                raw = fs.collect_filesystem(timeout=5)
            self.assertEqual((raw["status"], raw["error"]), ("success", []))
            self.assertEqual(raw["data"]["cat:" + str(script)].stdout, script.read_bytes())
            self.assertFalse(marker.exists())
            self.assertEqual(raw["data"]["find_suid_sgid:" + str(tree)].stdout, nul(both_bits))
            self.assertEqual(raw["data"]["cat:" + str(login)].stdout, b"")
            for path in (main, child, alias):
                self.assertEqual(raw["data"]["include_lines:" + str(path)].stdout, path.read_bytes())
            self.assertEqual(raw["data"]["read_stat:" + str(child)].stdout,
                             raw["data"]["read_stat:" + str(alias)].stdout)
            self.assertTrue(raw["data"]["stat:" + str(public)].stdout.startswith(b"1777 "))

    def test_live_findmnt_sources(self):
        for args, keys in ((["findmnt", "-D", "-k", "-J", "-l", "-o", "FSTYPE,TARGET,OPTIONS"],
                            {"target", "fstype", "options"}),
                           (["findmnt", "-k", "-J", "-l", "-o", "TARGET,OPTIONS"], {"target", "options"})):
            with self.subTest(args=args):
                errors = []
                result = fs._run("fixture", args, errors, 5)
                self.assertEqual(errors, [])
                rows = json.loads(result.stdout)["filesystems"]
                self.assertTrue(rows)
                self.assertTrue(all(keys <= r.keys() for r in rows))

    @unittest.skipUnless(os.path.isfile("/usr/sbin/sshd") and shutil.which("ssh-keygen"),
                         "OpenSSH server and ssh-keygen required")
    def test_openssh_include_syntax(self):
        hostkey = self.base / "key"
        main = self.base / "main"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostkey], check=True)
        names = ["a.conf", "a b.conf", "a#x", "literal*", "literal2", ".hidden", 'q"u', "sub/c.conf"]
        for i, name in enumerate(names):
            p = self.base / name
            p.parent.mkdir(exist_ok=True)
            p.write_text(f"AcceptEnv FS_MARKER_{i}\n")
        base = str(self.base)
        cases = [
            (f"Include={base}/a.conf", [0]),
            (f"iNcLuDe = '{base}/a b.conf' {base}/a#x # ignore this", [1, 2]),
            (f'Include "{base}/a b.conf"', [1]),
            (f"Include {base}/a\\ b.conf", [1]),
            (f"Include {base}/literal\\*", [3]),
            (f"Include {base}/literal*", [3, 4]),
            (f"Include {base}/s*/?.conf", [7]),
            (f"Include {base}/.*", [5]),
            (f'Include {base}/q\\"u', [6]),
            (f"Include {base}/none*", []),
        ]
        def sshd(*more):
            return subprocess.run(["/usr/sbin/sshd", *more, "-T", "-f", str(main)],
                                  env={**os.environ, "LC_ALL": "C", "LANGUAGE": "C"},
                                  timeout=5, capture_output=True)
        for declaration, indices in cases:
            with self.subTest(declaration=declaration):
                main.write_text(f"HostKey {hostkey}\n{declaration}\n")
                actual = sshd()
                self.assertEqual(actual.returncode, 0, actual.stderr)
                markers = [line.split()[-1] for line in actual.stdout.splitlines()
                           if line.startswith(b"acceptenv FS_MARKER_")]
                self.assertCountEqual(markers, [f"FS_MARKER_{i}".encode() for i in indices])
                collection = fs._Collection(5)
                read = collection.read(str(main), fs.FS_INCLUDE_LINES, AWK)
                self.assertEqual(read[1], declaration.encode() + b"\n")
                matches = []
                for pattern in fs._include_patterns(os.fsdecode(read[1].rstrip(b"\n"))):
                    matches.extend(fs._resolve_include(collection, pattern))
                self.assertCountEqual(matches, [str(self.base / names[i]) for i in indices])
                self.assertEqual(collection.errors, [])
        relative = "fs-collector-" + self.base.name + ".conf"
        main.write_text(f"HostKey {hostkey}\nInclude {relative}\n")
        actual = sshd("-ddd")
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertIn(("/etc/ssh/" + relative).encode(), actual.stderr)
        collection = fs._Collection(5)
        self.assertEqual(fs._resolve_include(collection, relative), [])
        self.assertTrue(any('["/etc/ssh",' in key for key in collection.data))
        self.assertEqual(collection.errors, [])


if __name__ == "__main__":
    unittest.main()
