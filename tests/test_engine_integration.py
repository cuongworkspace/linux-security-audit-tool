"""Pipeline, error boundaries, selected-module CLI and execution failures."""
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from subprocess import CompletedProcess
from unittest.mock import Mock, patch

import main
from audit_linux.rule_engine import (RuleEngineError, SnapshotError, check_pipeline_consistency,
                                     load_rules, run_rule_engine)
from audit_linux.rule_engine.conditions import COMPARISON_OPERATORS
from audit_linux.snapshot import MODULES

API = "audit_linux.rule_engine."
ENGINE = API + "engine."
PARSER_ERROR = {"scope": "group", "message": "Cannot extract evidence.", "exception": "ValueError"}


def block(status="success", data=None, collectors=(), parsers=()):
    return {"status": status, "data": {} if data is None else data,
            "error": {"collector": list(collectors), "parser": list(parsers)}}


def invoke(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main.main(list(args))
    return code, out.getvalue(), err.getvalue()


def results_by_id(report):
    return {r["id"]: r["status"] for group in report["results"].values() for r in group}


class StatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ssh_rules = load_rules(["ssh"])

    def test_success_does_not_fetch_error_in_engine(self):
        class Watched(dict):
            def __getitem__(self, key):
                if key == "error":
                    raise AssertionError("Engine accessed success errors")
                return super().__getitem__(key)
        snap = {"ssh": Watched(block("success", {"ssh.maxauthtries": "4"}))}
        out = run_rule_engine(snap, self.ssh_rules)
        self.assertEqual(results_by_id(out)["SSH-002"], "SUCCESS")
        self.assertFalse(out["errors"]["collector"])

    def test_partial_uses_data_and_aggregates_both_errors_once(self):
        snap = {"ssh": block("partial", {"ssh.maxauthtries": "4"}, ["stat: exit 1"], [PARSER_ERROR])}
        previous = deepcopy(snap)
        out = run_rule_engine(snap, self.ssh_rules)
        self.assertEqual(snap, previous)
        self.assertEqual(len(out["results"]["ssh"]), len(self.ssh_rules["ssh"]))
        self.assertEqual(results_by_id(out)["SSH-002"], "SUCCESS")
        self.assertEqual(out["errors"]["collector"], [{"module": "ssh", "message": "stat: exit 1"}])
        self.assertEqual(out["errors"]["parser"], [{"module": "ssh", **PARSER_ERROR}])
        out["errors"]["parser"][0]["scope"] = "changed"
        self.assertEqual(snap, previous)

    def test_module_error_bypasses_checks_and_retains_reference(self):
        snap = {"ssh": block("error", {"ssh.maxauthtries": "4"}, ["sshd: exit 1"], [PARSER_ERROR])}
        with patch(ENGINE + "check_evidence") as evidence, patch(ENGINE + "evaluate") as evaluate:
            out = run_rule_engine(snap, self.ssh_rules)
        evidence.assert_not_called()
        evaluate.assert_not_called()
        self.assertEqual(out["results"]["ssh"], [
            {"id": r["id"], "reference": r["reference"], "status": "FAIL"}
            for r in self.ssh_rules["ssh"]])
        self.assertEqual([len(out["errors"][k]) for k in ("collector", "parser", "evidence")], [1, 1, 0])

    def test_three_consistent_cases_without_warnings(self):
        for status, records in [("success", []), ("partial", ["err"]), ("error", ["err"])]:
            with self.assertNoLogs(ENGINE[:-1], level="WARNING"):
                check_pipeline_consistency({"ssh": block(status, collectors=records)}, ("ssh",))

    def test_inconsistent_cases_only_warn_without_reclassifying(self):
        for status, collectors, parsers in [("success", ["SECRET"], []), ("success", [], [PARSER_ERROR]),
                                             ("partial", [], []), ("error", [], [])]:
            snap = {"ssh": block(status, {"ssh.maxauthtries": 4}, collectors, parsers)}
            before = deepcopy(snap)
            with self.assertLogs(ENGINE[:-1], level="WARNING") as log, patch("main.snapshot", return_value=snap):
                code, text, _ = invoke("--assess", "ssh")
            self.assertEqual(len(log.output), 1)
            self.assertIn("module=ssh", log.output[0])
            self.assertNotIn("SECRET", repr(log.output) + text)
            self.assertEqual(snap, before)
            out = json.loads(text)
            self.assertEqual(set(out["errors"]), {"collector", "parser", "evidence"})
            self.assertFalse(out["errors"]["collector"] or out["errors"]["parser"])
            self.assertEqual(code, {"success": 0, "partial": 2, "error": 1}[status])
            self.assertEqual(results_by_id(out)["SSH-002"], "FAIL" if status == "error" else "SUCCESS")

    def test_ambiguity_and_null_are_not_promoted_to_scope_or_causes(self):
        snap = {"users": block("partial", {"users.users[*].uid": None, "users.groups[*].gid": []},
                               ["passwd: exit 1"])}
        out = run_rule_engine(snap)
        self.assertEqual(results_by_id(out)["GRP-001"], "SUCCESS")
        self.assertEqual(results_by_id(out)["USR-001"], "FAIL")
        self.assertEqual([e["code"] for e in out["errors"]["evidence"] if e["rule_id"] == "USR-001"],
                         ["NULL_VALUE"])

    def test_error_source_redaction_and_no_internal_data_in_output(self):
        snap = {"ssh": block("partial", {"ssh.maxauthtries": "$6$SECRET$hash"},
                             ["stat:/path/SECRET: exit 1", "sshd: Command 'SECRET' timed out",
                              "open: [Errno 13] SECRET", "fstat: SECRET"])}
        out = run_rule_engine(snap)
        self.assertNotIn("SECRET", json.dumps(out, allow_nan=False))
        self.assertEqual(len(out["errors"]["collector"]), 4)
        self.assertTrue(all(e["module"] == "ssh" for e in out["errors"]["collector"]))

    def test_parser_diagnostic_contains_only_public_text(self):
        private = {"scope": "shadow", "exception": "ValueError", "message": "password=SECRET"}
        snap = {"users": block("partial", parsers=[private])}
        out = run_rule_engine(snap)
        self.assertNotIn("SECRET", json.dumps(out))
        self.assertEqual(out["errors"]["parser"][0]["scope"], "shadow")
        self.assertEqual(snap["users"]["error"]["parser"][0], private)

    def test_collector_retains_categories_without_dynamic_target(self):
        snap = {"filesystem": block("error", collectors=[
            "scan_mounts: incomplete or conflicting metadata for '/SECRET'",
            "read_stat:/SECRET: not a regular file"])}
        out = run_rule_engine(snap)
        self.assertNotIn("SECRET", json.dumps(out))
        self.assertEqual([e["message"] for e in out["errors"]["collector"]],
                         ["scan_mounts: incomplete or conflicting metadata",
                          "read_stat: not a regular file"])

    def test_invalid_contract_not_a_security_failure(self):
        malformed = [block("unknown"), block("error", collectors=[None]),
                     block("partial", parsers=[{"message": "x"}]), block("success", []),
                     {"status": "partial", "error": {"collector": [], "parser": {}}}]
        for data in malformed:
            with self.subTest(data=data), self.assertRaises(RuleEngineError) as raised:
                run_rule_engine({"ssh": data}, self.ssh_rules)
            self.assertIsInstance(raised.exception.__cause__, SnapshotError)

    def test_missing_module_aborts_instead_of_becoming_disabled(self):
        with self.assertRaises(SnapshotError):
            check_pipeline_consistency({}, ("ssh",))
        with self.assertRaises(RuleEngineError) as err:
            run_rule_engine({}, self.ssh_rules)
        self.assertIsInstance(err.exception.__cause__, KeyError)

    def test_failure_inside_comparator_preserves_original_exception(self):
        snap = {"ssh": block(data={"ssh.permitrootlogin": "no", "ssh.maxauthtries": "4"})}
        bug = RuntimeError("SECRET_DEBUG")
        with patch.dict(COMPARISON_OPERATORS, {"lte": Mock(side_effect=bug)}):
            with self.assertRaises(RuleEngineError) as caught:
                run_rule_engine(snap, self.ssh_rules)
        self.assertIs(caught.exception.__cause__, bug)
        self.assertNotIn("SECRET", str(caught.exception))
        self.assertEqual((caught.exception.stage, caught.exception.module, caught.exception.rule_id),
                         ("conditions", "ssh", "SSH-002"))


class MainTests(unittest.TestCase):
    def test_live_pipeline_with_five_mock_collectors(self):
        def cp(stdout):
            return CompletedProcess(["test"], 0, stdout.encode(), b"")
        def raw(**kwargs):
            return {"data": {}, "error": [], "status": "success"}
        pairs = {m: (Mock(side_effect=raw), parser) for m, (_, parser) in MODULES.items()}
        pairs["ssh"] = (Mock(side_effect=OSError("SECRET")), pairs["ssh"][1])
        users = {"status": "partial", "data": {"passwd": cp("x:001\ny:1"), "group": cp("broken")},
                 "error": ["shadow: exit 2"]}
        pairs["users"] = (Mock(return_value=users), pairs["users"][1])
        fw = {"status": "success", "data": {"ufw_status": cp("Default: deny (routed)\n")}, "error": []}
        pairs["firewall"] = (Mock(return_value=fw), pairs["firewall"][1])
        with patch.dict(MODULES, pairs):
            code, text, err = invoke("--assess", "all")
        self.assertEqual(code, 1)
        self.assertNotIn("SECRET", text + err)
        out = json.loads(text)
        self.assertEqual(list(out["results"]), list(MODULES))
        self.assertEqual(len(results_by_id(out)), sum(map(len, load_rules(MODULES).values())))
        self.assertEqual(results_by_id(out)["USR-001"], "FAIL")
        self.assertEqual(results_by_id(out)["FW-005"], "SUCCESS")
        self.assertEqual([e["module"] for e in out["errors"]["collector"]], ["ssh", "users"])
        self.assertEqual([e["module"] for e in out["errors"]["parser"]], ["users"])
        self.assertFalse(any(e["module"] == "ssh" for e in out["errors"]["evidence"]))
        self.assertTrue(any(e["rule_id"] == "FW-005" for e in out["errors"]["evidence"]))
        for fn, _ in pairs.values():
            fn.assert_called_once_with(timeout=30)

    def test_one_many_repeated_and_all(self):
        for args, expected in [(("users",), ["users"]), (("users", "ssh", "users"), ["ssh", "users"]),
                               (("all",), list(MODULES)), ((), list(MODULES))]:
            with self.subTest(args=args):
                raw = {"data": {}, "error": [], "status": "success"}
                pairs = {m: (Mock(return_value=raw), parser) for m, (_, parser) in MODULES.items()}
                with patch.dict(MODULES, pairs), patch(API + "load_rules", wraps=load_rules) as load:
                    code, text, _ = invoke("--assess", *args)
                load.assert_called_once_with(tuple(expected))
                self.assertEqual(code, 0)
                self.assertEqual(list(json.loads(text)["results"]), expected)
                self.assertEqual([m for m, (fn, _) in pairs.items() if fn.called], expected)
                self.assertTrue(all(fn.call_count <= 1 for fn, _ in pairs.values()))

    def test_all_disabled_has_no_side_effects(self):
        with patch.object(main, "up_module", dict.fromkeys(MODULES, False)), \
             patch(API + "registry._read") as read, patch("audit_linux.snapshot.run_module") as pipeline:
            code, text, err = invoke("--assess")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(text), {"results": {}, "errors": {"collector": [], "parser": [], "evidence": []}})
        read.assert_not_called()
        pipeline.assert_not_called()

    def test_flags_missing_names_disabled_and_strict_booleans(self):
        self.assertEqual(main.selected_modules({"ssh": True, "services": False}), ("ssh",))
        self.assertEqual(main.selected_modules({}), ())
        for flags in ({"bogus": False}, {"ssh": "false"}, {"users": 1}):
            with self.assertRaises(ValueError):
                main.selected_modules(flags)

    def test_all_boolean_selections_with_actual_loader_and_mocked_collectors(self):
        from itertools import product
        from audit_linux.common.evidence_keys import KEYS
        rules = load_rules(MODULES)
        for states in product((False, True), repeat=len(MODULES)):
            flags = dict(zip(MODULES, states))
            selected = [m for m in MODULES if flags[m]]
            snap = {m: block("error", collectors=["collector: OSError"]) for m in selected}
            with self.subTest(states=states), patch.object(main, "up_module", flags), \
                 patch("main.snapshot", return_value=snap) as gather:
                code, text, err = invoke("--assess")
                self.assertEqual((code, err), (1 if selected else 0, ""))
                self.assertEqual(gather.call_args.kwargs["selection"], tuple(selected))
                out = json.loads(text)
                self.assertEqual(list(out["results"]), selected)
                self.assertEqual([e["module"] for e in out["errors"]["collector"]], selected)
                self.assertEqual(len(results_by_id(out)), sum(len(rules[m]) for m in selected))
                self.assertFalse(out["errors"]["evidence"])
                self.assertEqual(set(out["results"]) - set(KEYS), set())

    def test_custom_flags_and_ssh_options(self):
        with patch("sys.stdin.isatty", return_value=True), \
             patch.object(main, "up_module", {"users": False, "ssh": True}), \
             patch("main.snapshot", return_value={"ssh": block()}) as run:
            code, _, _ = invoke("--assess", "--timeout", "4", "--context", "user=test",
                                "--config", "demo", "--sshd", "/test/sshd", "--review")
        self.assertEqual(code, 0)
        run.assert_called_once_with(selection=("ssh",), reviewer=main.console_review,
                                    options={"ssh": {"timeout": 4, "context": "user=test",
                                                     "config": "demo", "sshd": "/test/sshd"}})

    def test_invalid_selection_rejected_before_collection(self):
        for args in (["all", "users"], ["bad"], ["users", "--config", "x"], ["--timeout", "nan"]):
            with patch("main.snapshot") as collect, self.assertRaises(SystemExit) as err:
                invoke("--assess", *args)
            self.assertEqual(err.exception.code, 2)
            collect.assert_not_called()

    def test_explicit_snapshot_is_unchanged(self):
        snap = {"firewall": block("partial", collectors=["packages: exit 1"])}
        with patch("main.snapshot", return_value=snap), patch(API + "load_rules") as load:
            code, text, err = invoke("--snapshot", "firewall")
        self.assertEqual((code, json.loads(text), err), (2, snap, ""))
        load.assert_not_called()

    def test_failure_stages_have_safe_stderr_and_no_partial_stdout(self):
        for target, stage in [(API + "load_rules", "registry"), (API + "load_sources", "registry"),
                              ("main.snapshot", "snapshot"), (API + "check_pipeline_consistency", "pipeline-contract"),
                              (ENGINE + "check_evidence", "evidence"), (ENGINE + "evaluate", "conditions"),
                              ("main.json.dumps", "serialization")]:
            with self.subTest(stage=stage), patch("main.snapshot", return_value={"ssh": block()}), \
                 patch(target, side_effect=RuntimeError("SECRET")):
                code, text, err = invoke("--assess", "ssh")
                self.assertEqual((code, text), (3, ""))
                self.assertIn("stage=" + stage, err)
                self.assertIn("RuntimeError", err)
                self.assertNotIn("SECRET", err)
                self.assertNotIn("Traceback", err)
                if stage in ("evidence", "conditions"):
                    self.assertIn("module=ssh rule=SSH-001", err)

    def test_unknown_status_and_missing_module(self):
        for snap in ({}, {"ssh": block("weird")}, {"ssh": {"status": "success", "data": {}}}):
            with patch("main.snapshot", return_value=snap):
                code, text, err = invoke("--assess", "ssh")
            self.assertEqual((code, text), (3, ""))
            self.assertIn("pipeline-contract", err)

    def test_keyboard_interrupt_and_exit_propagate(self):
        for exception in (KeyboardInterrupt, SystemExit):
            with patch("main.snapshot", return_value={"ssh": block()}), \
                 patch(ENGINE + "evaluate", side_effect=exception), self.assertRaises(exception):
                invoke("--assess", "ssh")
