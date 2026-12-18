"""Run with python3 -m unittest -v test_services_collector."""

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
    SVC_PACKAGES, SVC_APACHE2, SVC_NGINX, SVC_VSFTPD, SVC_SAMBA, SVC_TELNET,
    SVC_TFTP, SVC_SS_IPV4, SVC_SS_IPV6, SVC_POSTFIX, SVC_EXIM4, SVC_EXIM, SVC_SENDMAIL,
)
from audit_linux.collectors.services_collector import collect_services


SHOW = ["systemctl", "show", "--no-pager", "-p", "Id", "-p", "LoadState",
        "-p", "UnitFileState", "-p", "ActiveState"]
BASE = {
    SVC_PACKAGES: ["dpkg-query", "-W", r"-f=${Package}\t${db:Status-Status}\n"],
    SVC_APACHE2: SHOW + ["apache2.socket", "apache2.service"],
    SVC_NGINX: SHOW + ["nginx.service"],
    SVC_VSFTPD: SHOW + ["vsftpd.service"],
    SVC_SAMBA: SHOW + ["smbd.service"],
    SVC_TELNET: SHOW + ["inetutils-inetd.service"],
    SVC_TFTP: SHOW + ["tftpd-hpa.service"],
    SVC_SS_IPV4: ["ss", "-4", "-H", "-lntup"],
    SVC_SS_IPV6: ["ss", "-6", "-H", "-lntup"],
}
EXIM4_PATH = "/test/sbin/exim4"
EXIM_PATH = "/test/sbin/exim"
OPTIONAL = {
    SVC_POSTFIX: ["postconf", "-h", "inet_interfaces"],
    SVC_EXIM4: [EXIM4_PATH, "-bP", "local_interfaces"],
    SVC_EXIM: [EXIM_PATH, "-bP", "local_interfaces"],
    SVC_SENDMAIL: [
        "awk", "toupper($0) ~ /^[[:space:]]*O[[:space:]]+DAEMONPORTOPTIONS[[:space:]]*=/",
        "/etc/mail/sendmail.cf",
    ],
}
RAW_KEYS = {"packages", "apache2", "nginx", "vsftpd", "samba", "telnet", "tftpd_hpa",
            "ss_ipv4", "ss_ipv6", "postfix", "exim4", "exim", "sendmail"}
NO_MTA = b"base-files\tinstalled\n"
POSTFIX = b"postfix\tinstalled\n"
EXIM_LIGHT = b"exim4-daemon-light\tinstalled\n"
EXIM_HEAVY = b"exim4-daemon-heavy\tinstalled\n"
SENDMAIL = b"sendmail-bin\tinstalled\n"
NOT_FOUND = b"LoadState=not-found\nUnitFileState=\nActiveState=inactive\n"


class ServicesContractTests(unittest.TestCase):
    def check_case(self, status, *, packages=NO_MTA, branches=(), binaries=(), probes=(),
                   failures=None, stdout=None, stderr=None, discovery_error=None, **options):
        """Check the entire raw contract against independently specified calls and outcomes."""
        commands = {**BASE, **{key: OPTIONAL[key] for key in branches}}
        outputs = {key: b"" for key in commands}
        outputs.update({SVC_PACKAGES: packages, SVC_POSTFIX: b"loopback-only\n"})
        outputs.update(stdout or {})
        failures, stderr = failures or {}, stderr or {}
        expected_errors, results, originals = [], {}, {}
        for key, args in commands.items():
            rc = failures.get(key, 0)
            if isinstance(rc, BaseException):
                results[key] = rc
                expected_errors.append(f"{key}: {rc}")
            else:
                originals[key] = (args.copy(), rc, outputs[key], stderr.get(key, b""))
                results[key] = subprocess.CompletedProcess(args.copy(), rc, outputs[key], stderr.get(key, b""))
                if rc:
                    expected_errors.append(f"{key}: exit {rc}")
        if discovery_error:
            expected_errors.append(discovery_error)

        pending = iter(results.items())
        calls = []
        paths = {name: path for name, path in (("exim4", EXIM4_PATH), ("exim", EXIM_PATH)) if name in binaries}
        with patch.dict(os.environ, {"LANGUAGE": "vi", "LC_ALL": "vi_VN.UTF-8", "SVC_TEST": "keep"}):
            parent = dict(os.environ)
            child = {**parent, "LC_ALL": "C", "LANGUAGE": "C"}

            def run(args, *, capture_output, check, timeout, env):
                key, value = next(pending)
                self.assertIsInstance(args, list)
                self.assertEqual(args, commands[key])
                self.assertIs(capture_output, True)
                self.assertIs(check, False)
                self.assertEqual(timeout, options.get("timeout", 30))
                self.assertIsNot(env, os.environ)
                self.assertTrue(env == child)
                self.assertTrue(dict(os.environ) == parent)
                calls.append(key)
                if isinstance(value, BaseException):
                    raise value
                return value

            with (patch("audit_linux.collectors.services_collector.subprocess.run", side_effect=run),
                  patch("audit_linux.collectors.services_collector.shutil.which", side_effect=paths.get) as which):
                raw = collect_services(**options)
            self.assertTrue(dict(os.environ) == parent)
        self.assertEqual(which.call_args_list, [call(name) for name in probes])
        self.assertEqual(calls, list(commands))
        self.assertEqual(set(raw), {"status", "data", "error"})
        self.assertIsInstance(raw["data"], dict)
        self.assertEqual(set(raw["data"]), RAW_KEYS)
        self.assertEqual(raw["status"], status)
        self.assertCountEqual(raw["error"], expected_errors)
        self.assertIsInstance(raw["error"], list)
        for key, value in raw["data"].items():
            if key not in originals:
                self.assertIsNone(value, key)
            else:
                self.assertIsInstance(value, subprocess.CompletedProcess)
                self.assertIs(value, results[key])
                self.assertIsInstance(value.stdout, bytes)
                self.assertIsInstance(value.stderr, bytes)
                self.assertEqual((value.args, value.returncode, value.stdout, value.stderr), originals[key])
        return raw

    def test_s01_no_mta(self):
        self.check_case("success", timeout=7)

    def test_s02_postfix(self):
        self.check_case("success", packages=POSTFIX, branches=(SVC_POSTFIX,))

    def test_s03_exim4(self):
        self.check_case("success", packages=EXIM_LIGHT, branches=(SVC_EXIM4,),
                        binaries=("exim4",), probes=("exim4",))

    def test_s04_exim(self):
        self.check_case("success", packages=EXIM_HEAVY, branches=(SVC_EXIM,),
                        binaries=("exim",), probes=("exim4", "exim"))

    def test_s05_both_executables(self):
        self.check_case("success", packages=EXIM_HEAVY + EXIM_LIGHT, branches=(SVC_EXIM4,),
                        binaries=("exim4", "exim"), probes=("exim4",))

    def test_s06_sendmail(self):
        self.check_case("success", packages=SENDMAIL, branches=(SVC_SENDMAIL,),
                        stdout={SVC_SENDMAIL: b"O DaemonPortOptions=Addr=127.0.0.1\n"})

    def test_s07_multiple_mtas(self):
        self.check_case("success", packages=POSTFIX + EXIM_LIGHT + SENDMAIL,
                        branches=(SVC_POSTFIX, SVC_EXIM4, SVC_SENDMAIL),
                        binaries=("exim4",), probes=("exim4",))

    def test_s08_config_files_only(self):
        self.check_case("success", packages=b"postfix\tconfig-files\nsendmail-bin\tconfig-files\n")

    def test_s09_bad_exit_inventory(self):
        self.check_case("partial", packages=POSTFIX, failures={SVC_PACKAGES: 2})

    def test_s10_inventory_timeout(self):
        self.check_case("partial", failures={SVC_PACKAGES: subprocess.TimeoutExpired(BASE[SVC_PACKAGES], 30)})

    def test_s11_malformed_inventory(self):
        for row in (b"no-separator", b"\tinstalled", b"postfix\t", b"postfix\tinstaled",
                    b"two words\tinstalled", b"postfix\tinstalled\textra", b""):
            with self.subTest(row=row):
                self.check_case("partial", packages=POSTFIX + row + b"\n" + SENDMAIL,
                                discovery_error="packages: invalid dpkg inventory row 2")

    def test_s12_no_exim_executable(self):
        self.check_case("partial", packages=EXIM_HEAVY, probes=("exim4", "exim"),
                        discovery_error="exim: installed daemon has no exim4 or exim executable")

    def test_s13_postconf_nonzero(self):
        self.check_case("partial", packages=POSTFIX, branches=(SVC_POSTFIX,), failures={SVC_POSTFIX: 1})

    def test_s14_chosen_exim_fails(self):
        for error in (1, FileNotFoundError(errno.ENOENT, "exim disappeared")):
            with self.subTest(error=error):
                self.check_case("partial", packages=EXIM_LIGHT, branches=(SVC_EXIM4,),
                                binaries=("exim4", "exim"), probes=("exim4",), failures={SVC_EXIM4: error})

    def test_s15_sendmail_no_match(self):
        self.check_case("success", packages=SENDMAIL, branches=(SVC_SENDMAIL,), stdout={SVC_SENDMAIL: b""})

    def test_s16_unreadable_sendmail_config(self):
        self.check_case("partial", packages=SENDMAIL, branches=(SVC_SENDMAIL,),
                        failures={SVC_SENDMAIL: 2}, stderr={SVC_SENDMAIL: b"Permission denied\n"})

    def test_s17_unit_failure(self):
        self.check_case("partial", failures={SVC_APACHE2: 1})

    def test_s18_missing_unit_zero(self):
        self.check_case("success", stdout={SVC_NGINX: NOT_FOUND})

    def test_s19_missing_unit_nonzero(self):
        self.check_case("partial", stdout={SVC_NGINX: NOT_FOUND}, failures={SVC_NGINX: 4})

    def test_s20_ss_ipv4_failure(self):
        self.check_case("partial", failures={SVC_SS_IPV4: 1})

    def test_s21_ss_ipv6_failure(self):
        self.check_case("partial", failures={SVC_SS_IPV6: 1})

    def test_s22_ss_empty_output(self):
        self.check_case("success", stdout={SVC_SS_IPV4: b"", SVC_SS_IPV6: b""})

    def test_s23_all_nonzero(self):
        self.check_case("error", failures=dict.fromkeys(BASE, 1))

    def test_s24_all_exceptions(self):
        self.check_case("error", failures={key: FileNotFoundError(errno.ENOENT, args[0]) for key, args in BASE.items()})

    def test_s25_one_success(self):
        self.check_case("partial", failures={key: 1 for key in BASE if key != SVC_SS_IPV6})

    def test_s26_failed_with_partial_stdout(self):
        self.check_case("partial", failures={SVC_SS_IPV4: 2}, stdout={SVC_SS_IPV4: b"tcp LISTEN "},
                        stderr={SVC_SS_IPV4: b"read error\n"})

    def test_s27_success_with_stderr(self):
        self.check_case("success", stderr={SVC_SS_IPV4: b"notice\xff\n"})

    def test_s28_active_enabled(self):
        self.check_case("success", stdout={SVC_NGINX: b"Id=nginx.service\nLoadState=loaded\n"
                                                     b"UnitFileState=enabled\nActiveState=active\n"})

    def test_s29_locale_override(self):
        self.check_case("success", packages=POSTFIX + EXIM_HEAVY + SENDMAIL, timeout=8,
                        branches=(SVC_POSTFIX, SVC_EXIM, SVC_SENDMAIL),
                        binaries=("exim",), probes=("exim4", "exim"))

    def test_empty_successful_inventory(self):
        self.check_case("success", packages=b"")

    def test_one_mta_failure_still_runs_others(self):
        self.check_case("partial", packages=POSTFIX + EXIM_LIGHT + SENDMAIL,
                        branches=(SVC_POSTFIX, SVC_SENDMAIL), probes=("exim4", "exim"),
                        failures={SVC_POSTFIX: 5},
                        discovery_error="exim: installed daemon has no exim4 or exim executable")


@unittest.skipUnless(shutil.which("awk") and shutil.which("dpkg-query"), "requires awk and dpkg-query")
class SendmailFixtureTests(unittest.TestCase):
    def check_filter(self, text, expected):
        # Use native dpkg-query and awk against synthetic package/configuration files.
        real_run = subprocess.run
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "status").write_text(
                "Package: sendmail-bin\nStatus: install ok installed\nArchitecture: all\n"
                "Version: 1\nMaintainer: Test <audit@example.invalid>\nDescription: synthetic package\n\n",
                encoding="ascii")
            cf = root / "sendmail.cf"
            cf.write_bytes(text)

            def run(args, **kwargs):
                if args[0] == "dpkg-query":
                    return real_run(args, **kwargs)
                if args[0] == "awk":
                    self.assertEqual(args, OPTIONAL[SVC_SENDMAIL])
                    return real_run([*args[:-1], str(cf)], **kwargs)
                self.assertIn(args, BASE.values())
                return subprocess.CompletedProcess(args, 0, b"", b"")

            with (patch.dict(os.environ, DPKG_ADMINDIR=temp),
                  patch("audit_linux.collectors.services_collector.subprocess.run", side_effect=run)):
                raw = collect_services()
        self.assertEqual((raw["status"], raw["error"]), ("success", []))
        self.assertEqual(raw["data"][SVC_PACKAGES].stdout, SENDMAIL)
        self.assertEqual(raw["data"][SVC_SENDMAIL].returncode, 0)
        self.assertEqual(raw["data"][SVC_SENDMAIL].stdout, expected)

    def test_case_spacing_comments_and_duplicates(self):
        lines = (b"O DaemonPortOptions=Port=smtp,Addr=127.0.0.1\n",
                 b"  o\tdaemonportoptions  = Addr=::1  # literal text\n",
                 b"O DaemonPortOptions=Port=smtp,Addr=127.0.0.1\n")
        self.check_filter(b"# O DaemonPortOptions=ignored\n" + b"".join(lines)
                          + b"O DaemonPortOptionsExtra=ignored\n", b"".join(lines))

    def test_no_matching_directive(self):
        self.check_filter(b"  # o daemonportoptions=ignored\nO Other=1\n", b"")


@unittest.skipUnless(sys.platform.startswith("linux") and Path("/etc/debian_version").is_file(),
                     "requires Debian/Ubuntu")
class HostTests(unittest.TestCase):
    def test_native_readonly_collection(self):
        raw = collect_services()
        self.assertEqual(set(raw["data"]), RAW_KEYS)
        self.assertEqual(set(raw), {"status", "data", "error"})
        for key, args in BASE.items():
            result = raw["data"][key]
            if result is None:
                self.assertTrue(any(msg.startswith(key + ":") for msg in raw["error"]))
            else:
                self.assertEqual(result.args, args)
                self.assertIsInstance(result.stdout, bytes)
                self.assertIsInstance(result.stderr, bytes)
                if result.returncode:
                    self.assertIn(f"{key}: exit {result.returncode}", raw["error"])
        successful = any(r is not None and r.returncode == 0 for r in raw["data"].values())
        if not successful:
            self.assertEqual(raw["status"], "error")
        else:
            self.assertEqual(raw["status"], "partial" if raw["error"] else "success")


if __name__ == "__main__":
    unittest.main()
