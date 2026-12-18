"""Run with python3 -m unittest -v test_ssh_collector on GNU/Linux."""

import errno
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from audit_linux.common.command_ids import SSH_BANNER_CONTENT, SSH_BANNER_STAT, SSH_CONFIG
from audit_linux.collectors.ssh_collector import DEFAULT_SSHD, collect_ssh


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.banner = "/etc/issue.net"
        self.fd = 71
        self.info = SimpleNamespace(st_mode=stat.S_IFREG, st_dev=10, st_ino=20)
        self.metadata = b"10 20 regular file\n"
        self.config_output = b"usepam yes\nbanner /etc/issue.net\n"
        self.content = b"Authorized access only.\n"
        self.overrides = {}

    def check(self, status, config_rc, stat_rc, cat_rc, error_step=None, **options):
        """Check the contract, original results, call order, arguments, and fd lifetime."""
        sshd_args = [options.get("sshd", DEFAULT_SSHD), "-T"]
        if "config" in options:
            sshd_args.extend(["-f", options["config"]])
        if "context" in options:
            sshd_args.extend(["-C", options["context"]])
        commands = {
            SSH_CONFIG: sshd_args,
            SSH_BANNER_STAT: ["stat", "-L", "-c", "%d %i %F", "--", self.banner],
            SSH_BANNER_CONTENT: ["cat"],
        }
        outputs = {
            SSH_CONFIG: (self.config_output, b""),
            SSH_BANNER_STAT: (self.metadata, b""),
            SSH_BANNER_CONTENT: (self.content, b""),
        }
        outcomes = {}
        original = {}
        expected_calls = []
        codes = {SSH_CONFIG: config_rc, SSH_BANNER_STAT: stat_rc, SSH_BANNER_CONTENT: cat_rc}
        for key, args in commands.items():
            value = self.overrides.get(key, outputs[key])
            if isinstance(value, BaseException):
                outcomes[key] = value
            elif codes[key] is not None:
                stdout, stderr = value
                outcomes[key] = subprocess.CompletedProcess(args.copy(), codes[key], stdout, stderr)
                original[key] = (args.copy(), codes[key], stdout, stderr)
            else:
                continue
            expected_calls.append(key)

        events = Mock()
        run = events.run
        run.side_effect = [outcomes[key] for key in expected_calls]
        events.open.return_value = self.fd
        events.fstat.return_value = self.info
        if error_step == "open":
            events.open.side_effect = PermissionError(errno.EACCES, "open denied")
        if error_step == "fstat" and isinstance(self.info, OSError):
            events.fstat.side_effect = self.info
        with (
            patch("audit_linux.collectors.ssh_collector.subprocess.run", run),
            patch("audit_linux.collectors.ssh_collector.os.open", events.open),
            patch("audit_linux.collectors.ssh_collector.os.fstat", events.fstat),
            patch("audit_linux.collectors.ssh_collector.os.close", events.close),
        ):
            raw = collect_ssh(**options)

        self.assertEqual(set(raw), {"status", "data", "error"})
        self.assertEqual(raw["status"], status)
        self.assertIsInstance(raw["error"], list)
        self.assertEqual(len(raw["error"]), int(error_step is not None))
        if error_step is not None:
            self.assertTrue(raw["error"][0].startswith(error_step + ":"), raw["error"])
        data = raw["data"]
        self.assertIsInstance(data, dict)
        self.assertEqual(set(data), {"sshd", "stat", "cat"})
        for key in (SSH_BANNER_CONTENT, SSH_CONFIG, SSH_BANNER_STAT):
            if codes[key] is None:
                self.assertIsNone(data[key])
            else:
                result = data[key]
                self.assertIsInstance(result, subprocess.CompletedProcess)
                self.assertIs(result, outcomes[key])
                self.assertEqual((result.args, result.returncode, result.stdout, result.stderr),
                                 original[key])

        self.assertEqual(run.call_count, len(expected_calls))
        for key, invocation in zip(expected_calls, run.call_args_list):
            self.assertEqual(invocation.args, (commands[key],))
            kwargs = invocation.kwargs
            self.assertIs(kwargs["capture_output"], True)
            self.assertIs(kwargs["check"], False)
            self.assertFalse(kwargs.get("shell"))
            self.assertEqual(kwargs["timeout"], options.get("timeout", 30))
            self.assertEqual(kwargs.get("stdin"), self.fd if key == SSH_BANNER_CONTENT else None)
            expected_env = dict(os.environ, LC_ALL="C") if key == SSH_BANNER_STAT else None
            self.assertEqual(kwargs.get("env"), expected_env)

        order = ["run"] * (1 + int(SSH_BANNER_STAT in expected_calls))
        if SSH_BANNER_CONTENT in expected_calls or error_step in ("open", "fstat"):
            events.open.assert_called_once_with(self.banner, os.O_RDONLY | os.O_NONBLOCK)
            order.append("open")
            if error_step != "open":
                events.fstat.assert_called_once_with(self.fd)
                events.close.assert_called_once_with(self.fd)
                order.append("fstat")
                if SSH_BANNER_CONTENT in expected_calls:
                    order.append("run")
                order.append("close")
        self.assertEqual([name for name, _, _ in events.mock_calls], order)

    def test_01_regular(self):
        self.check("success", 0, 0, 0)

    def test_02_none(self):
        self.config_output = b"banner none\n"
        self.check("success", 0, None, None)

    def test_03_stat_missing(self):
        self.overrides[SSH_BANNER_STAT] = (b"", b"stat: No such file or directory\n")
        self.check("partial", 0, 1, None, "stat")

    def test_04_stat_denied(self):
        self.overrides[SSH_BANNER_STAT] = (b"", b"stat: Permission denied\n")
        self.check("partial", 0, 1, None, "stat")

    def test_05_stat_timeout(self):
        self.overrides[SSH_BANNER_STAT] = subprocess.TimeoutExpired(["stat"], 30)
        self.check("partial", 0, None, None, "stat")

    def test_06_cat_nonzero(self):
        self.overrides[SSH_BANNER_CONTENT] = (b"Authorized", b"cat: Input/output error\n")
        self.check("partial", 0, 0, 1, "cat")

    def test_07_cat_oserror(self):
        self.overrides[SSH_BANNER_CONTENT] = OSError(errno.EIO, "cat failed")
        self.check("partial", 0, 0, None, "cat")

    def test_08_directory(self):
        self.metadata = b"10 20 directory\n"
        self.check("partial", 0, 0, None, "stat")

    def test_09a_valueless(self):
        self.config_output = b"banner\n"
        self.check("success", 0, None, None)

    def test_09b_absent(self):
        self.config_output = b"usepam yes\n"
        self.check("success", 0, None, None)

    def test_09c_relative(self):
        self.banner = "issue.net"
        self.config_output = b"banner issue.net\n"
        self.check("success", 0, 0, 0)

    def test_10_sshd_nonzero(self):
        self.overrides[SSH_CONFIG] = (b"", b"bad configuration option\n")
        self.check("error", 255, None, None, DEFAULT_SSHD)

    def test_11_sshd_missing(self):
        self.overrides[SSH_CONFIG] = FileNotFoundError(errno.ENOENT, "sshd missing")
        self.check("error", None, None, None, DEFAULT_SSHD)

    def test_12a_device_changed(self):
        self.info.st_dev += 1
        self.check("partial", 0, 0, None, "fstat")

    def test_12b_inode_changed(self):
        self.info.st_ino += 1
        self.check("partial", 0, 0, None, "fstat")

    def test_13_open_fails(self):
        self.check("partial", 0, 0, None, "open")

    def test_14_fstat_fails(self):
        self.info = OSError(errno.EIO, "fstat failed")
        self.check("partial", 0, 0, None, "fstat")

    def test_15_opened_fifo(self):
        self.info.st_mode = stat.S_IFIFO
        self.check("partial", 0, 0, None, "fstat")

    def test_16_empty_file(self):
        self.metadata = b"10 20 regular empty file\n"
        self.content = b""
        self.check("success", 0, 0, 0)

    def test_config_argument(self):
        self.check("success", 0, 0, 0, config="sshd test.conf")

    def test_context_argument(self):
        self.check("success", 0, 0, 0, context="user=alice,addr=192.0.2.1")

    def test_config_and_context(self):
        self.check("success", 0, 0, 0, sshd="/custom/sshd", config="one.conf", context="user=bob")

    def test_timeout_each_command(self):
        self.check("success", 0, 0, 0, timeout=7)

    def test_path_with_spaces(self):
        self.banner = "/etc/notice to users"
        self.config_output = b"banner /etc/notice to users\n"
        self.check("success", 0, 0, 0)

    def test_relative_path_missing(self):
        self.banner = "issue.net"
        self.config_output = b"banner issue.net\n"
        self.overrides[SSH_BANNER_STAT] = (b"", b"stat: No such file or directory\n")
        self.check("partial", 0, 1, None, "stat")

    def test_success_with_stderr(self):
        for key, stdout in ((SSH_CONFIG, self.config_output), (SSH_BANNER_STAT, self.metadata),
                            (SSH_BANNER_CONTENT, self.content)):
            self.overrides[key] = (stdout, b"notice\n")
        self.check("success", 0, 0, 0)

    def test_unusable_metadata(self):
        for metadata in (b"10\n", b"broken 20 regular file\n"):
            with self.subTest(metadata=metadata):
                self.metadata = metadata
                self.check("partial", 0, 0, None, "stat")


@unittest.skipUnless(all(shutil.which(cmd) for cmd in (DEFAULT_SSHD, "ssh-keygen", "stat", "cat")),
                     "requires OpenSSH and GNU coreutils")
class LinuxIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        host_key = root / "host_key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(host_key)],
                       capture_output=True, check=True)
        self.banner = root / "login banner"
        self.link = root / "banner link"
        self.link.symlink_to(self.banner)
        self.config = root / "sshd_config"
        self.config.write_text(f'HostKey {host_key}\nBanner "{self.link}"\n'
                               'Match User reviewer\n    Banner none\n', encoding="utf-8")

    def collect(self, **kwargs):
        raw = collect_ssh(config=self.config, **kwargs)
        self.assertEqual(set(raw), {"status", "data", "error"})
        self.assertIsInstance(raw["data"], dict)
        self.assertEqual(set(raw["data"]), {SSH_CONFIG, SSH_BANNER_STAT, SSH_BANNER_CONTENT})
        sshd = raw["data"][SSH_CONFIG]
        self.assertEqual(sshd.returncode, 0, sshd.stderr)
        return raw

    def test_read_symlink(self):
        content = b"Notice\r\n\xff\x00\n"
        self.banner.write_bytes(content)
        raw = self.collect()
        self.assertEqual((raw["status"], raw["error"]), ("success", []))
        data = raw["data"]
        self.assertEqual(data[SSH_BANNER_STAT].args[-1], str(self.link))
        self.assertEqual(data[SSH_BANNER_CONTENT].args, ["cat"])
        self.assertEqual(data[SSH_BANNER_CONTENT].stdout, content)

    def test_empty_banner(self):
        self.banner.touch()
        raw = self.collect()
        self.assertEqual((raw["status"], raw["error"]), ("success", []))
        self.assertTrue(raw["data"][SSH_BANNER_STAT].stdout.endswith(b" regular empty file\n"))
        self.assertEqual(raw["data"][SSH_BANNER_CONTENT].stdout, b"")

    def test_missing_target(self):
        raw = self.collect()
        self.assertEqual((raw["status"], len(raw["error"])), ("partial", 1))
        self.assertIn(b"No such file or directory", raw["data"][SSH_BANNER_STAT].stderr)
        self.assertIsNone(raw["data"][SSH_BANNER_CONTENT])

    def test_match_context(self):
        raw = self.collect(context="user=reviewer,addr=192.0.2.1,host=lab")
        self.assertEqual((raw["status"], raw["error"]), ("success", []))
        self.assertIn(b"banner none", raw["data"][SSH_CONFIG].stdout.splitlines())
        self.assertIsNone(raw["data"][SSH_BANNER_STAT])
        self.assertIsNone(raw["data"][SSH_BANNER_CONTENT])


if __name__ == "__main__":
    unittest.main()
