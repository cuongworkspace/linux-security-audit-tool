"""Exercise the interactive and unattended entry points without modifying host settings."""
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import main
from audit_linux.admin_review import apply_reviews
from audit_linux.snapshot import MODULES
from test_engine_registry import fixture_snapshot
from test_reporting import payload


class Input(io.StringIO):
    def isatty(self):
        return True


@contextmanager
def working_dir():
    original = Path.cwd()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.chdir(tmp)
            yield Path(tmp)
        finally:
            os.chdir(original)


def invoke(args, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    with patch("sys.stdin", stdin if stdin is not None else io.StringIO()), \
         redirect_stdout(out), redirect_stderr(err):
        code = main.main(args)
    return code, out.getvalue(), err.getvalue()


def saved(folder):
    paths = list((folder / "reports").iterdir())
    assert len(paths) == 2
    doc = json.loads(next(p for p in paths if p.suffix == ".json").read_text("utf-8"))
    html = next(p for p in paths if p.suffix == ".html").read_text("utf-8")
    assert payload(html) == doc
    return doc


class CommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snap = fixture_snapshot()

    def test_no_flags_runs_all_prompts_once_and_saves_two_files(self):
        terminal = Input("\nunused\n")
        with working_dir() as tmp, patch("main.snapshot", return_value=self.snap) as run:
            code, text, err = invoke([], terminal)
            self.assertEqual(code, 0)
            self.assertEqual(terminal.readline(), "unused\n")
            self.assertEqual(err.count("Enable manual evidence review?"), 1)
            self.assertIsNone(run.call_args.kwargs["reviewer"])
            self.assertEqual(run.call_args.kwargs["selection"], tuple(MODULES))
            self.assertIn("[SUCCESS] HTML report saved:", text)
            self.assertIn("[SUCCESS] JSON report saved:", text)
            self.assertEqual(saved(tmp)["summary"]["success"], 47)

    def test_batch_never_reads_or_prompts(self):
        terminal = Mock()
        terminal.isatty.side_effect = AssertionError("Batch inspected input")
        terminal.readline.side_effect = AssertionError("Batch read input")
        with working_dir() as tmp, patch("main.snapshot", return_value=self.snap) as gather:
            code, _, err = invoke(["-b"], terminal)
            self.assertEqual(code, 0)
            self.assertIsNone(gather.call_args.kwargs["reviewer"])
            self.assertIn("review skipped", err)
            self.assertNotIn("Enable manual", err)
            report = saved(tmp)
            self.assertTrue(report["metadata"]["batch"])
            self.assertFalse(report["metadata"]["manual_review"])

    def test_non_terminal_never_uses_piped_approval(self):
        stream = io.StringIO("y\na\n")
        with working_dir(), patch("main.snapshot", return_value=self.snap) as run:
            code, _, err = invoke([], stream)
            self.assertEqual(code, 0)
            self.assertEqual(stream.tell(), 0)
            self.assertNotIn("Enable manual", err)
            self.assertIsNone(run.call_args.kwargs["reviewer"])

    def test_explicit_review_without_terminal_ignores_pipe(self):
        for option in ([], ["--snapshot"], ["--assess"]):
            stream = io.StringIO("a\\n")
            with working_dir(), patch("main.snapshot", return_value=self.snap) as run:
                code, _, _ = invoke(["--review", *option], stream)
                self.assertEqual(code, 0)
                self.assertIsNone(run.call_args.kwargs["reviewer"])
                self.assertEqual(stream.tell(), 0)

    def test_selected_modules_use_short_flags_and_canonical_order(self):
        selected = {k: self.snap[k] for k in ("ssh", "users")}
        with working_dir() as tmp, patch("main.snapshot", return_value=selected) as run:
            code, text, _ = invoke(["users","-C","user=PRIVATE","ssh","-T","4.5","-f","/PRIVATE","-b","ssh"])
            self.assertEqual(code, 0)
            run.assert_called_once_with(selection=("ssh", "users"), reviewer=None,
                options={"ssh":{"context":"user=PRIVATE","config":"/PRIVATE","timeout":4.5},"users":{"timeout":4.5}})
            report = saved(tmp)
            self.assertEqual(list(report["results"]), ["ssh", "users"])
            self.assertEqual(report["summary"]["total"], 20)
            self.assertNotIn("PRIVATE", json.dumps(report) + text)

    def test_malformed_args_never_collect(self):
        with patch("main.snapshot") as run:
            for args in (["-T","-1"], ["-T","inf"], ["-T","nan"], ["-b","--review"],
                         ["-C","user=a","users"], ["all","ssh"], ["file"], ["--snapshot","--assess"]):
                with self.subTest(args=args), self.assertRaises(SystemExit):
                    invoke(args)
            run.assert_not_called()

    def test_terminal_approval_reaches_engine_without_exporting_payload(self):
        cmd = subprocess.CompletedProcess(["sshd","-T"],0,b"allowusers PRIVATE\npermitrootlogin no\n",b"")
        for answer, expected in [("a", "SUCCESS"), ("r", "FAIL"), ("", "FAIL")]:
            with self.subTest(answer=answer), working_dir() as tmp, patch("subprocess.run",return_value=cmd):
                code, _, err = invoke(["ssh"],Input("y\n" + answer + "\n"))
                self.assertEqual(code, 0)
                self.assertEqual(err.count("Enable manual"), 1)
                self.assertEqual(err.count("[a] Approve"), 1)
                self.assertIn("PRIVATE", err)
                report = saved(tmp)
                self.assertNotIn("PRIVATE", json.dumps(report))
                row = next(r for r in report["results"]["ssh"] if r["id"] == "SSH-003")
                self.assertEqual(row["status"], expected)
                self.assertEqual(row["conditions"]["C2"]["actual_state"], "VALUE" if answer else "NULL")

    def test_failed_collector_logs_safely_and_still_reports(self):
        with working_dir() as tmp, patch("subprocess.run", side_effect=OSError(13, "PRIVATE")):
            code, text, err = invoke(["ssh", "-b"])
            report = saved(tmp)
            self.assertEqual(code, 1)
            self.assertIn("[collector] ssh", err)
            self.assertNotIn("PRIVATE", text + err + json.dumps(report))
            self.assertEqual(report["summary"]["fail"], 14)
            self.assertEqual(report["summary"]["pipeline_status"], "error")
            self.assertFalse(report["errors"]["evidence"])

    def test_partial_pipeline_collects_parser_diagnostics(self):
        raw = {"status":"partial", "error":["shadow: exit 2"], "data":{
            "group":subprocess.CompletedProcess(["awk"],0,b"bad record\n",b""),
            "passwd":subprocess.CompletedProcess(["awk"],0,b"example:1000\n",b"")}}
        with working_dir() as tmp, patch.dict(MODULES, {"users":(Mock(return_value=raw), MODULES["users"][1])}):
            code, text, err = invoke(["--batch","users"])
            report = saved(tmp)
            self.assertEqual(code, 2)
            self.assertIn("Pipeline: partial", text)
            self.assertIn("[collector] users", err)
            self.assertIn("[parser] users", err)
            self.assertEqual(report["summary"]["error_counts"]["parser"], 1)

    def test_explicit_stdout_modes_do_not_save_reports(self):
        with working_dir() as tmp, patch("main.snapshot", return_value=self.snap):
            for opt in ("--assess", "--snapshot"):
                code, text, _ = invoke([opt,"all"])
                self.assertEqual(code, 0)
                self.assertTrue(json.loads(text))
            self.assertEqual(list(tmp.iterdir()), [])

    def test_export_failure_does_not_claim_success(self):
        with working_dir() as tmp, patch("main.snapshot", return_value=self.snap), \
             patch("audit_linux.reporting.output.write_reports", side_effect=OSError("PRIVATE")):
            code, text, err = invoke(["-b"])
            self.assertEqual((code,text), (3,""))
            self.assertIn("stage=save-reports", err)
            self.assertNotIn("PRIVATE", err)
            self.assertEqual(list(tmp.iterdir()), [])

    def test_subprocess_from_outside_repo_with_ssh_fixture(self):
        with working_dir() as tmp:
            executable = tmp / "sample-sshd"
            executable.write_text(
                '#!/bin/sh\n[ "$LC_ALL:$LANGUAGE" = C:C ] || exit 1\n'
                '[ "$1" = "-T" ] || exit 1\n'
                'printf "permitrootlogin no\\nmaxauthtries 4\\nbanner none\\n"\n')
            executable.chmod(0o700)
            result = subprocess.run([sys.executable,"-B",str(Path(main.__file__).resolve()),
                                     "-b","--sshd",str(executable),"ssh"],
                                    env={**os.environ, "LC_ALL":"POSIX","LANGUAGE":"fr"},
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = saved(tmp)
            self.assertEqual(report["summary"]["total"], 14)
            self.assertEqual(report["results"]["ssh"][1]["conditions"]["C1"]["actual"],4)
            self.assertEqual(report["results"]["ssh"][1]["status"],"SUCCESS")


class PrivilegedFileReviewTests(unittest.TestCase):
    key = "filesystem.suid_sgid.review_items[*].decision"
    tmp = "filesystem.tmp.privileged_files"

    def decisions(self, identities, count):
        data = {self.tmp: ["/example"] * count}
        cb = Mock(return_value="approved")
        request = {"evidence_key": self.key, "temporary_key": self.tmp}
        with patch("audit_linux.admin_review._file_identity", side_effect=identities):
            apply_reviews("filesystem", data, [request], cb)
        return data[self.key], cb

    def test_decisions_bind_to_each_file(self):
        info = {"inode": 12, "device": 1}
        with self.assertLogs("audit_linux.admin_review", level="WARNING"):
            answers, callback = self.decisions([info, info, info, {**info,"inode": 13}], 2)
        self.assertEqual(answers, ["approved",None])
        self.assertEqual(callback.call_count, 2)

    def test_files_without_identity_do_not_prompt(self):
        answers, callback = self.decisions([None,None], 2)
        self.assertEqual(answers, [None,None])
        callback.assert_not_called()

    def test_non_regular_paths_never_qualify(self):
        from audit_linux.admin_review import _file_identity
        for mode in (stat.S_IFLNK | stat.S_ISUID, stat.S_IFREG | 0o755, stat.S_IFDIR | stat.S_ISGID):
            with patch("os.stat", return_value=SimpleNamespace(st_mode=mode)) as check:
                self.assertIsNone(_file_identity("/example"))
                check.assert_called_once_with("/example", follow_symlinks=False)


class FullRunTests(unittest.TestCase):
    """Supply host responses at the command boundary, keeping all five pipelines active."""

    @staticmethod
    def response(args, **options):
        assert options["env"]["LC_ALL"] == options["env"]["LANGUAGE"] == "C"
        command = Path(args[0]).name
        last = args[-1]
        if command == "sshd":
            text = ("permitrootlogin no\nmaxauthtries 4\nallowusers analyst\nbanner none\n"
                    "clientaliveinterval 300\nclientalivecountmax 2\ndisableforwarding yes\n"
                    "gssapiauthentication no\nhostbasedauthentication no\nignorerhosts yes\n"
                    "logingracetime 30\nloglevel INFO\npermitemptypasswords no\n"
                    "permituserenvironment no\nusepam yes\n")
        elif command == "awk":
            text = {"/etc/passwd":"root:0\nanalyst:1000", "/etc/group":"root:0\nstaff:1000",
                    "/etc/shadow":"analyst:1:120:7:30", "/etc/default/ufw":'DEFAULT_FORWARD_POLICY="DROP"',
                    "/etc/login.defs":"PASS_MIN_DAYS 1\nPASS_MAX_DAYS 120\nPASS_WARN_AGE 7"}[last]
        elif command == "useradd":
            text = "INACTIVE=30"
        elif command == "stat":
            text = "600 0 0 root"
        elif command == "find":
            text = ""
        elif command == "findmnt":
            text = json.dumps({"filesystems":[{"fstype":"ext4","target":"/","options":"rw"}]})
        elif command == "ufw":
            text = "Status: active\nDefault: deny (incoming), deny (outgoing), deny (routed)\n"
        elif command == "dpkg-query":
            text = "ufw\tinstalled\n"
        elif command == "sysctl":
            text = "0"
        elif command == "systemctl":
            units = args[args.index("ActiveState") + 1:]
            text = "\n\n".join("Id=" + unit + "\n" + (
                "LoadState=loaded\nUnitFileState=enabled\nActiveState=active"
                if unit == "ufw.service" else "LoadState=not-found") for unit in units)
        elif command == "ss":
            text = ""
        else:
            raise AssertionError(command)
        return subprocess.CompletedProcess(args, 0, text.encode("utf-8"), b"")

    @staticmethod
    def read_file(collector, path, source, args):
        content = {"/etc/login.defs":b"UMASK 027\n","/etc/profile":b"umask 027\n","/etc/ssh/sshd_config":b""}[path]
        collector.data[source + ":" + path] = subprocess.CompletedProcess(args,0,content,b"")
        return (1,2), content

    def test_from_collector_calls_through_report_files(self):
        with working_dir() as tmp, patch("subprocess.run", side_effect=self.response), \
             patch("audit_linux.collectors.filesystem_collector._Collection.read", self.read_file):
            code, text, err = invoke(["-b"])
            self.assertEqual(code, 0, text + err)
            report = saved(tmp)
            self.assertEqual(report["summary"]["pipeline_status"], "success")
            self.assertEqual(report["summary"]["total"], 47)
            self.assertFalse(report["errors"]["collector"] or report["errors"]["parser"])
            self.assertIn("SSH-003", {e["rule_id"] for e in report["errors"]["evidence"]})
            self.assertNotIn("analyst", json.dumps(report))
            self.assertEqual([len(g) for g in report["results"].values()], [14,6,15,5,7])
            self.assertEqual(report["summary"]["modules"]["firewall"]["success"], 5)
            self.assertEqual(report["summary"]["modules"]["ssh"]["success"], 12)
            self.assertEqual(report["summary"]["modules"]["services"]["success"], 7)
