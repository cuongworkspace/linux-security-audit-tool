"""Run with python3 -m unittest -v test_firewall_collector on Ubuntu/Debian."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from audit_linux.common.command_ids import (
    FW_DEFAULT_FORWARD_POLICY,
    FW_IP_FORWARD,
    FW_PACKAGES,
    FW_UFW_SERVICE,
    FW_UFW_STATUS,
)
from audit_linux.collectors.firewall_collector import collect_firewall


COMMANDS = {
    FW_UFW_STATUS: ["ufw", "status", "verbose"],
    FW_PACKAGES: ["dpkg-query", "-W", r"-f=${Package}\t${db:Status-Status}\n"],
    FW_UFW_SERVICE: [
        "systemctl", "show", "--no-pager", "-p", "Id", "-p", "LoadState",
        "-p", "UnitFileState", "-p", "ActiveState", "ufw.service",
    ],
    FW_IP_FORWARD: ["sysctl", "-n", "net.ipv4.ip_forward"],
    FW_DEFAULT_FORWARD_POLICY: [
        "awk", "toupper($0) ~ /^[[:space:]]*DEFAULT_FORWARD_POLICY[[:space:]]*=/",
        "/etc/default/ufw",
    ],
}
STDOUT = {
    FW_UFW_STATUS: b"Status: active\nDefault: deny (incoming), deny (outgoing), deny (routed)\n",
    FW_PACKAGES: b"base-files\tinstalled\nufw\tinstalled\n",
    FW_UFW_SERVICE: b"Id=ufw.service\nLoadState=loaded\nUnitFileState=enabled\nActiveState=active\n",
    FW_IP_FORWARD: b"0\n",
    FW_DEFAULT_FORWARD_POLICY: b'DEFAULT_FORWARD_POLICY="DROP"\n',
}
NOT_FOUND = b"Id=ufw.service\nLoadState=not-found\nUnitFileState=\nActiveState=inactive\n"


class FirewallTests(unittest.TestCase):
    def check_case(self, status, failures=None, *, stdout=None, stderr=None, **options):
        """Verify the five attempts, locale, result identity and source-specific errors."""
        failures = failures or {}
        stdout = {**STDOUT, **(stdout or {})}
        stderr = stderr or {}
        outcomes, originals, expected_errors = {}, {}, []
        for key, args in COMMANDS.items():
            rc = failures.get(key, 0)
            if isinstance(rc, BaseException):
                outcomes[key] = rc
                expected_errors.append(f"{key}: {rc}")
            else:
                original = (args.copy(), rc, stdout[key], stderr.get(key, b""))
                originals[key] = original
                outcomes[key] = subprocess.CompletedProcess(args.copy(), *original[1:])
                if rc:
                    expected_errors.append(f"{key}: exit {rc}")

        sequence = iter(outcomes.values())
        attempted = []
        timeout = options.get("timeout", 30)
        initial_locale = {"LC_ALL": "vi_VN.UTF-8", "LANGUAGE": "vi", "FW_TEST_MARKER": "kept"}
        with patch.dict(os.environ, initial_locale):
            parent = dict(os.environ)
            expected_env = {**parent, "LC_ALL": "C", "LANGUAGE": "C"}

            def run(args, *, capture_output, check, timeout, env):
                result = next(sequence)
                attempted.append((args.copy(), timeout))
                self.assertIs(capture_output, True)
                self.assertIs(check, False)
                self.assertIsNot(env, os.environ)
                self.assertTrue(env == expected_env, "subprocess locale or inherited environment differs")
                self.assertTrue(dict(os.environ) == parent, "process environment changed during collection")
                if isinstance(result, BaseException):
                    raise result
                return result

            with patch("audit_linux.collectors.firewall_collector.subprocess.run", side_effect=run):
                raw = collect_firewall(**options)
            self.assertTrue(dict(os.environ) == parent, "process environment changed after collection")

        self.assertEqual(attempted, [(args, timeout) for args in COMMANDS.values()])
        self.assertEqual(set(raw), {"status", "data", "error"})
        self.assertEqual(raw["status"], status)
        self.assertEqual(raw["error"], expected_errors)
        data = raw["data"]
        self.assertIsInstance(data, dict)
        self.assertEqual(set(data), {"ufw_status", "packages", "ufw_service", "ip_forward",
                                     "default_forward_policy"})
        for key, outcome in outcomes.items():
            if isinstance(outcome, BaseException):
                self.assertIsNone(data[key])
            else:
                result = data[key]
                self.assertIs(result, outcome)
                self.assertIsInstance(result, subprocess.CompletedProcess)
                self.assertIsInstance(result.stdout, bytes)
                self.assertIsInstance(result.stderr, bytes)
                self.assertEqual((result.args, result.returncode, result.stdout, result.stderr),
                                 originals[key])

    def test_01_success(self):
        self.check_case("success", timeout=7)

    def test_02_ufw_failed(self):
        self.check_case("partial", {FW_UFW_STATUS: 1})

    def test_03_packages_failed(self):
        self.check_case("partial", {FW_PACKAGES: 1})

    def test_04_systemctl_failed(self):
        self.check_case("partial", {FW_UFW_SERVICE: 1})

    def test_05_sysctl_failed(self):
        self.check_case("partial", {FW_IP_FORWARD: 1})

    def test_06_awk_failed(self):
        self.check_case("partial", {FW_DEFAULT_FORWARD_POLICY: 2})

    def test_07_ufw_timeout(self):
        self.check_case("partial", {FW_UFW_STATUS: subprocess.TimeoutExpired(COMMANDS[FW_UFW_STATUS], 30)})

    def test_08_systemctl_oserror(self):
        self.check_case("partial", {FW_UFW_SERVICE: OSError("systemctl failed to start")})

    def test_09_mixed_failures(self):
        self.check_case("partial", {FW_UFW_STATUS: 1, FW_PACKAGES: OSError("spawn failed"),
                                    FW_IP_FORWARD: 1})

    def test_10_only_sysctl_succeeds(self):
        self.check_case("partial", {key: 1 for key in COMMANDS if key != FW_IP_FORWARD})

    def test_11_all_nonzero(self):
        self.check_case("error", dict.fromkeys(COMMANDS, 1))

    def test_12_all_exceptions(self):
        self.check_case("error", {key: FileNotFoundError(args[0]) for key, args in COMMANDS.items()})

    def test_13_all_failed_mixed(self):
        self.check_case("error", {FW_UFW_STATUS: 1, FW_PACKAGES: OSError("spawn failed"),
                                  FW_UFW_SERVICE: 1, FW_IP_FORWARD: subprocess.TimeoutExpired("sysctl", 30),
                                  FW_DEFAULT_FORWARD_POLICY: 1})

    def test_14_inactive_no_default(self):
        self.check_case("success", stdout={FW_UFW_STATUS: b"Status: inactive\n"})

    def test_15_disabled_unit(self):
        self.check_case("success", stdout={FW_UFW_SERVICE: b"Id=ufw.service\nLoadState=loaded\n"
                                                           b"UnitFileState=disabled\nActiveState=inactive\n"})

    def test_16_unit_not_found_zero(self):
        self.check_case("success", stdout={FW_UFW_SERVICE: NOT_FOUND})

    def test_17_unit_not_found_nonzero(self):
        self.check_case("partial", {FW_UFW_SERVICE: 1}, stdout={FW_UFW_SERVICE: NOT_FOUND})

    def test_18_no_policy_line(self):
        self.check_case("success", stdout={FW_DEFAULT_FORWARD_POLICY: b""})

    def test_19_stderr_with_zero(self):
        self.check_case("success", stderr={FW_IP_FORWARD: b"notice\xff\n"})

    def test_20_failed_with_stdout(self):
        self.check_case("partial", {FW_UFW_STATUS: 1}, stdout={FW_UFW_STATUS: b"Status: active\n"},
                        stderr={FW_UFW_STATUS: b"read error\n"})

    def test_21_noncompliant_settings(self):
        self.check_case("success", stdout={
            FW_UFW_STATUS: b"Status: active\nDefault: allow (incoming), allow (outgoing), allow (routed)\n",
            FW_IP_FORWARD: b"1\n", FW_DEFAULT_FORWARD_POLICY: b'DEFAULT_FORWARD_POLICY="ACCEPT"\n',
        })

    def test_22_inventory_without_ufw(self):
        self.check_case("success", stdout={FW_PACKAGES: b"base-files\tinstalled\n"})

    def check_missing_ufw(self, unit_rc):
        failures = {FW_UFW_STATUS: FileNotFoundError("ufw"), FW_DEFAULT_FORWARD_POLICY: 2}
        if unit_rc:
            failures[FW_UFW_SERVICE] = unit_rc
        self.check_case("partial", failures, stdout={
            FW_PACKAGES: b"base-files\tinstalled\n", FW_UFW_SERVICE: NOT_FOUND,
            FW_DEFAULT_FORWARD_POLICY: b"",
        }, stderr={FW_DEFAULT_FORWARD_POLICY: b"no such file\n"})

    def test_23_missing_ufw_unit_nonzero(self):
        self.check_missing_ufw(1)

    def test_24_missing_ufw_unit_zero(self):
        self.check_missing_ufw(0)


@unittest.skipUnless(shutil.which("awk") and shutil.which("grep"), "requires awk and grep")
class AwkTests(unittest.TestCase):
    def check_policy(self, contents, expected_stdout, *, missing=False):
        """Run the collector's awk program and the reference grep filter on a temporary path."""
        real_run = subprocess.run
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / "ufw defaults"
            if not missing:
                policy.write_bytes(contents)

            def run(args, **kwargs):
                if args[0] == "awk":
                    self.assertEqual(args[-1], "/etc/default/ufw")
                    return real_run([*args[:-1], str(policy)], **kwargs)
                return subprocess.CompletedProcess(args, 0, b"", b"")

            with patch("audit_linux.collectors.firewall_collector.subprocess.run", side_effect=run):
                raw = collect_firewall()
            reference = real_run(
                ["grep", "-Ei", "^[[:space:]]*DEFAULT_FORWARD_POLICY[[:space:]]*=", str(policy)],
                capture_output=True, check=False, timeout=30, env={**os.environ, "LC_ALL": "C", "LANGUAGE": "C"},
            )
        result = raw["data"][FW_DEFAULT_FORWARD_POLICY]
        self.assertEqual(result.stdout, expected_stdout)
        self.assertEqual(result.stdout, reference.stdout)
        if missing:
            self.assertNotEqual(result.returncode, 0)
            self.assertNotEqual(result.stderr, b"")
            self.assertGreater(reference.returncode, 1)
            self.assertEqual(raw["status"], "partial")
            self.assertEqual(raw["error"], [f"{FW_DEFAULT_FORWARD_POLICY}: exit {result.returncode}"])
        else:
            self.assertEqual(result.returncode, 0)
            self.assertEqual(reference.returncode, 0 if expected_stdout else 1)
            self.assertEqual((raw["status"], raw["error"]), ("success", []))

    def test_exact_matching_lines(self):
        lines = (b'DEFAULT_FORWARD_POLICY="DROP"\n', b'  DEFAULT_FORWARD_POLICY="REJECT"\n',
                 b'default_forward_policy="accept"\n', b'DEFAULT_FORWARD_POLICY \t = "DROP"  # keep\n',
                 b'DEFAULT_FORWARD_POLICY="DROP"\n')
        data = b"# DEFAULT_FORWARD_POLICY=DROP\n" + b"".join(lines) + b"OTHER_DEFAULT_FORWARD_POLICY=DROP\n"
        self.check_policy(data, b"".join(lines))

    def test_no_match(self):
        self.check_policy(b"  # DEFAULT_FORWARD_POLICY=ACCEPT\nDEFAULT_FORWARD_POLICY_EXTRA=DROP\n", b"")

    def test_missing_file(self):
        self.check_policy(b"", b"", missing=True)


@unittest.skipUnless(sys.platform.startswith("linux") and Path("/etc/debian_version").is_file()
                     and shutil.which("dpkg-query"), "requires Debian/Ubuntu and dpkg-query")
class NativeCollectorTests(unittest.TestCase):
    def test_native_package_format(self):
        # Supply a private dpkg database so the test works even on a stripped-down host.
        with tempfile.TemporaryDirectory() as admin_dir:
            records = [
                f"Package: {name}\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n"
                "Maintainer: Test <audit@example.invalid>\nDescription: synthetic package\n\n"
                for name in ("ufw", "fixture-other")
            ]
            (Path(admin_dir) / "status").write_text("".join(records), encoding="ascii")
            with patch.dict(os.environ, DPKG_ADMINDIR=admin_dir):
                result = collect_firewall()["data"][FW_PACKAGES]
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertCountEqual(result.stdout.splitlines(), [b"ufw\tinstalled", b"fixture-other\tinstalled"])

    def test_collect_with_host_commands(self):
        raw = collect_firewall()
        self.assertEqual(set(raw), {"status", "data", "error"})
        self.assertEqual(set(raw["data"]), set(COMMANDS))
        packages = raw["data"][FW_PACKAGES]
        self.assertIsInstance(packages, subprocess.CompletedProcess)
        self.assertEqual(packages.returncode, 0, packages.stderr)
        native = subprocess.run(COMMANDS[FW_PACKAGES], capture_output=True, check=False, timeout=30,
                                env={**os.environ, "LC_ALL": "C", "LANGUAGE": "C"})
        self.assertEqual((packages.stdout, packages.stderr, packages.returncode),
                         (native.stdout, native.stderr, native.returncode))
        failed = []
        for key, args in COMMANDS.items():
            result = raw["data"][key]
            if result is None:
                failed.append(key)
                continue
            self.assertEqual(result.args, args)
            self.assertIsInstance(result.stdout, bytes)
            self.assertIsInstance(result.stderr, bytes)
            if result.returncode:
                failed.append(key)
        self.assertEqual([message.split(":", 1)[0] for message in raw["error"]], failed)
        self.assertEqual(raw["status"], "partial" if failed else "success")


if __name__ == "__main__":
    unittest.main()
