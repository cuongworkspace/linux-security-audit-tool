"""Run with python3 -m unittest -v test_users_collector."""

import errno
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

from audit_linux.common.command_ids import (
    SSH_BANNER_CONTENT,
    SSH_BANNER_STAT,
    SSH_CONFIG,
    USERS_GROUP,
    USERS_LOGIN_DEFS,
    USERS_PASSWD,
    USERS_SHADOW,
    USERS_USERADD,
)
from audit_linux.collectors.users_collector import collect_users


# Independent expectations for both the source IDs and the argument vectors.
COMMANDS = {
    USERS_GROUP: ["awk", "-F:", '{print $1 ":" $3}', "/etc/group"],
    USERS_PASSWD: ["awk", "-F:", '{print $1 ":" $3}', "/etc/passwd"],
    USERS_LOGIN_DEFS: [
        "awk", "$1 ~ /^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE)$/ {print $0}",
        "/etc/login.defs",
    ],
    USERS_SHADOW: [
        "awk", "-F:", r'$2 ~ /^\$.+\$/ {print $1 ":" $4 ":" $5 ":" $6 ":" $7}',
        "/etc/shadow",
    ],
    USERS_USERADD: ["useradd", "-D"],
}
OUTPUTS = {
    USERS_GROUP: b"root:0\nstaff:1000\n",
    USERS_PASSWD: b"root:0\nalice:1000\n",
    USERS_LOGIN_DEFS: b"PASS_MAX_DAYS 365\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
    USERS_SHADOW: b"alice:1:365:7:30\n",
    USERS_USERADD: b"GROUP=100\nHOME=/home\nINACTIVE=-1\nSHELL=/bin/sh\n",
}


class UsersCollectorTests(unittest.TestCase):
    def check_case(self, status, failures=None, *, stdout=None, stderr=None, **options):
        """Verify all five calls, their untouched results, and one error per failure."""
        failures = failures or {}
        stdout = {**OUTPUTS, **(stdout or {})}
        stderr = stderr or {}
        timeout = options.get("timeout", 30)
        outcomes = {}
        originals = {}
        expected_errors = []
        for key, args in COMMANDS.items():
            rc = failures.get(key, 0)
            if isinstance(rc, BaseException):
                outcomes[key] = rc
                expected_errors.append(f"{key}: {rc}")
                continue
            result = subprocess.CompletedProcess(args.copy(), rc, stdout[key], stderr.get(key, b""))
            outcomes[key] = result
            originals[key] = (args.copy(), rc, result.stdout, result.stderr)
            if rc:
                expected_errors.append(f"{key}: exit {rc}")

        with patch("audit_linux.collectors.users_collector.subprocess.run", side_effect=list(outcomes.values())) as run:
            raw = collect_users(**options)
        self.assertEqual(run.call_args_list, [
            call(args, capture_output=True, check=False, timeout=timeout,
                 env=dict(os.environ, LC_ALL='C', LANGUAGE='C'))
            for args in COMMANDS.values()
        ])
        self.assertEqual(set(raw), {"status", "data", "error"})
        self.assertEqual(raw["status"], status)
        self.assertEqual(raw["error"], expected_errors)
        data = raw["data"]
        self.assertIsInstance(data, dict)
        self.assertEqual(set(data), {"group", "passwd", "login_defs", "shadow", "useradd"})
        for key, expected in outcomes.items():
            result = data[key]
            if isinstance(expected, BaseException):
                self.assertIsNone(result)
            else:
                self.assertIsInstance(result, subprocess.CompletedProcess)
                self.assertIs(result, expected)
                self.assertEqual((result.args, result.returncode, result.stdout, result.stderr),
                                 originals[key])

    def test_01_success(self):
        self.check_case("success", timeout=7)

    def test_02_group_nonzero(self):
        self.check_case("partial", {USERS_GROUP: 1})

    def test_03_passwd_nonzero(self):
        self.check_case("partial", {USERS_PASSWD: 1})

    def test_04_login_defs_nonzero(self):
        self.check_case("partial", {USERS_LOGIN_DEFS: 1})

    def test_05_shadow_denied(self):
        self.check_case("partial", {USERS_SHADOW: 1},
                        stderr={USERS_SHADOW: b"awk: cannot open /etc/shadow: Permission denied\n"})

    def test_06_useradd_nonzero(self):
        self.check_case("partial", {USERS_USERADD: 1})

    def test_07_group_timeout(self):
        self.check_case("partial", {USERS_GROUP: subprocess.TimeoutExpired(COMMANDS[USERS_GROUP], 30)})

    def test_08_passwd_oserror(self):
        self.check_case("partial", {USERS_PASSWD: FileNotFoundError(errno.ENOENT, "awk missing")})

    def test_09_mixed_errors(self):
        self.check_case("partial", {USERS_GROUP: 1, USERS_PASSWD: OSError("spawn failed"),
                                    USERS_SHADOW: 1})

    def test_10_only_shadow_succeeds(self):
        self.check_case("partial", {key: 1 for key in COMMANDS if key != USERS_SHADOW})

    def test_11_all_nonzero(self):
        self.check_case("error", dict.fromkeys(COMMANDS, 1))

    def test_12_all_exceptions(self):
        self.check_case("error", {key: OSError("spawn failed") for key in COMMANDS})

    def test_13_all_failed_different_causes(self):
        self.check_case("error", {USERS_GROUP: 1, USERS_PASSWD: OSError("spawn failed"),
                                  USERS_LOGIN_DEFS: 1, USERS_SHADOW: subprocess.TimeoutExpired("awk", 30),
                                  USERS_USERADD: 1})

    def test_14_empty_login_defs(self):
        self.check_case("success", stdout={USERS_LOGIN_DEFS: b""})

    def test_15_empty_shadow(self):
        self.check_case("success", stdout={USERS_SHADOW: b""})

    def test_16_nonempty_stderr_on_success(self):
        self.check_case("success", stderr={USERS_USERADD: b"notice\xff\n"})

    def test_17_partial_stdout_on_failure(self):
        self.check_case("partial", {USERS_SHADOW: 1}, stdout={USERS_SHADOW: b"alice:1:365:"},
                        stderr={USERS_SHADOW: b"read error\n"})

    def test_18_duplicate_ids(self):
        self.check_case("success", stdout={USERS_GROUP: b"staff:27\nops:27\n",
                                           USERS_PASSWD: b"alice:1000\nbob:1000\n"})

    def test_19_aging_values(self):
        self.check_case("success", stdout={USERS_SHADOW: b"bob:0:99999:7:\n",
                                           USERS_LOGIN_DEFS: b"PASS_MAX_DAYS 99999\nPASS_MAX_DAYS 365\n"})

    def test_shared_ids(self):
        self.assertEqual((SSH_CONFIG, SSH_BANNER_STAT, SSH_BANNER_CONTENT), ("sshd", "stat", "cat"))
        self.assertEqual((USERS_GROUP, USERS_PASSWD, USERS_LOGIN_DEFS, USERS_SHADOW, USERS_USERADD),
                         ("group", "passwd", "login_defs", "shadow", "useradd"))


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("awk") and shutil.which("useradd"),
                     "requires Linux, awk and useradd")
class LinuxCommandTests(unittest.TestCase):
    def test_filters_with_synthetic_files(self):
        # Use native awk for every filter, with synthetic input in place of the four /etc files.
        fixtures = {
            "group": b"team:x:27:a\nops:x:27:b\n",
            "passwd": b"daemon:x:1:1::/:/bin/false\nalice:x:1000:27::/:/bin/sh\nbob:x:1000:27::/:/bin/sh\n",
            "login.defs": b"# PASS_MAX_DAYS 1\nPASS_MAX_DAYS 99999\nPASS_MAX_DAYS 365\n"
                          b"  PASS_MIN_DAYS 0\nPASS_WARN_AGE 7\nOTHER 3\n",
            "shadow": b"alpha:$test$FAKE_ONLY:20000:0:99999:7::::\n"
                      b"locked:!$test$FAKE_ONLY:20000:0:10:7:30::\n"
                      b"absent::20000:1:365:7:30::\n"
                      b"disabled:*:20000:1:365:7:30::\n"
                      b"nomatch:plain:20000:1:365:7:30::\n"
                      b"beta:$test$OTHER_FAKE:20000:1:365:7:30::\n",
        }
        real_run = subprocess.run
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, content in fixtures.items():
                (root / name).write_bytes(content)

            def run_with_fixtures(args, **kwargs):
                if args == ["useradd", "-D"]:
                    return subprocess.CompletedProcess(args, 0, OUTPUTS[USERS_USERADD], b"")
                self.assertEqual(args[0], "awk")
                return real_run([*args[:-1], str(root / Path(args[-1]).name)], **kwargs)

            with patch("audit_linux.collectors.users_collector.subprocess.run", side_effect=run_with_fixtures):
                raw = collect_users()
        self.assertEqual((raw["status"], raw["error"]), ("success", []))
        data = raw["data"]
        self.assertEqual(data[USERS_GROUP].stdout, b"team:27\nops:27\n")
        self.assertEqual(data[USERS_PASSWD].stdout, b"daemon:1\nalice:1000\nbob:1000\n")
        self.assertEqual(data[USERS_LOGIN_DEFS].stdout,
                         b"PASS_MAX_DAYS 99999\nPASS_MAX_DAYS 365\n  PASS_MIN_DAYS 0\nPASS_WARN_AGE 7\n")
        self.assertEqual(data[USERS_SHADOW].stdout, b"alpha:0:99999:7:\nbeta:1:365:7:30\n")
        self.assertEqual(data[USERS_USERADD].args, ["useradd", "-D"])
        self.assertEqual(data[USERS_USERADD].stdout, OUTPUTS[USERS_USERADD])

    def test_live_unprivileged_collection(self):
        # Exercise the production paths only when the process cannot read the host shadow file.
        if not os.path.isfile("/etc/shadow") or os.access("/etc/shadow", os.R_OK):
            self.skipTest("requires an existing shadow file inaccessible to this user")
        # Some containers also deny access to the audit interface used by useradd.
        # Compare with its native result under the same account.
        native = subprocess.run(["useradd", "-D"], capture_output=True, check=False, timeout=30)
        raw = collect_users()
        self.assertEqual(set(raw["data"]), set(COMMANDS))
        for key, args in COMMANDS.items():
            result = raw["data"][key]
            self.assertIsInstance(result, subprocess.CompletedProcess)
            self.assertEqual(result.args, args)
            self.assertIsInstance(result.stdout, bytes)
            self.assertIsInstance(result.stderr, bytes)
        self.assertNotEqual(raw["data"][USERS_SHADOW].returncode, 0)
        useradd = raw["data"][USERS_USERADD]
        self.assertEqual((useradd.returncode, useradd.stdout, useradd.stderr),
                         (native.returncode, native.stdout, native.stderr))
        self.assertEqual(raw["status"], "partial")
        self.assertEqual(raw["error"], [f"{key}: exit {raw['data'][key].returncode}"
                                       for key in COMMANDS if raw["data"][key].returncode != 0])


if __name__ == "__main__":
    unittest.main()
