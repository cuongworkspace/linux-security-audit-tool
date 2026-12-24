"""Report coverage, evidence visibility, integrity and export checks."""
import json
import os
import re
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import jsonschema
import yaml

from audit_linux.reporting.catalog import load_catalog
from audit_linux.reporting.model import build_report
from audit_linux.reporting.output import render_html, write_reports
from audit_linux.rule_engine import load_rules, load_sources, run_rule_engine, registry
from test_engine_registry import fixture_snapshot, by_id


def make_report(snap, sources=None):
    return build_report(snap, load_rules(snap), load_sources() if sources is None else sources,
                        started=datetime.now(timezone.utc), batch=True, manual_review=False, timeout=3)


def read_schema(name):
    return json.loads((registry.ROOT / "schemas" / (name + ".schema.json")).read_text(encoding="utf-8"))


def flatten(tree):
    if isinstance(tree, str):
        yield tree
    else:
        for branch in next(iter(tree.values())):
            yield from flatten(branch)


def payload(html):
    return json.loads(re.search(r'<script type="application/json" id="payload">(.*?)</script>', html)[1])


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = fixture_snapshot()
        cls.good = make_report(cls.base)
        cls.schema = read_schema("report")

    def setUp(self):
        self.snap = deepcopy(self.base)

    def test_report_contract_covers_selected_modules(self):
        jsonschema.validate(self.good, self.schema)
        self.assertEqual(len(by_id(self.good)), 47)
        self.assertEqual(self.good["summary"]["success_rate"], 100)
        self.assertEqual(self.good["summary"]["error_count"], 0)
        self.assertEqual(self.good["summary"]["pipeline_status"], "success")
        self.assertEqual(len(self.good["metadata"]["modules"]), 5)
        for row in by_id(self.good).values():
            self.assertEqual(list(flatten(row["condition_tree"])), list(row["conditions"]))
            self.assertTrue(row["source"]["page"] > 0)
            self.assertTrue(row["recommendation"].strip())

    def test_all_recommendations_validate_and_join_by_reference(self):
        schema = read_schema("recommendation")
        for module in self.snap:
            items = yaml.safe_load((registry.ROOT / "recommendations" / (module + ".yaml")).read_text("utf-8"))
            jsonschema.validate(items, schema)
            for rule in self.good["results"][module]:
                self.assertEqual(rule["recommendation"], items[rule["reference"]]["recommendation"])
        ssh = by_id(self.good)["SSH-003"]
        self.assertEqual(ssh["reference"], "SRC-SSH-010")
        self.assertEqual(ssh["source"]["section"], "5.1.5")
        self.assertEqual(ssh["source"]["page"], 571)

    def test_incomplete_guidance_is_not_silently_published(self):
        rules, src = load_rules(["ssh"]), load_sources()
        with patch.object(registry, "_read", return_value={}):
            with self.assertRaises(ValueError):
                load_catalog(rules, src)

    def test_legacy_engine_contract_and_inputs_are_unchanged(self):
        baseline = deepcopy(self.snap)
        out = run_rule_engine(self.snap)
        for rid, row in by_id(self.good).items():
            self.assertEqual({k: row[k] for k in ("id", "status", "reference")}, by_id(out)[rid])
        self.assertEqual(self.good["errors"], out["errors"])
        self.assertEqual(self.snap, baseline)

    def test_repeated_field_keeps_both_predicates_and_typed_value(self):
        self.snap["ssh"]["data"]["ssh.logingracetime"] = "061"
        row = by_id(make_report({"ssh": self.snap["ssh"]}))["SSH-012"]
        self.assertEqual(row["condition_tree"], {"all": ["C1", "C2"]})
        self.assertEqual([c["actual"] for c in row["conditions"].values()], [61, 61])
        self.assertEqual([c["matched"] for c in row["conditions"].values()], [True, False])
        self.assertEqual(row["status"], "FAIL")

    def test_evidence_errors_are_counted_per_field_not_per_condition(self):
        data = self.snap["ssh"]["data"]
        del data["ssh.permitrootlogin"]
        data["ssh.maxauthtries"] = None
        data["ssh.logingracetime"] = "X-PRIVATE-X"
        report = make_report({"ssh": self.snap["ssh"]})
        rows = by_id(report)
        self.assertEqual(rows["SSH-001"]["conditions"]["C1"]["actual_state"], "MISSING")
        self.assertEqual(rows["SSH-002"]["conditions"]["C1"]["actual_state"], "NULL")
        for item in rows["SSH-012"]["conditions"].values():
            self.assertEqual(item["actual_state"], "INVALID")
            self.assertIsNone(item["matched"])
        self.assertEqual(report["summary"]["error_counts"]["evidence"], 3)
        self.assertNotIn("X-PRIVATE-X", json.dumps(report))
        jsonschema.validate(report, self.schema)

    def test_redact_sensitive_values_while_preserving_match(self):
        self.snap["ssh"]["data"].update({
            "ssh.access_control.directives": ["AllowUsers X-PRIVATE-X"],
            "ssh.banner": "/etc/X-PRIVATE-X", "ssh.permitrootlogin": "X-PRIVATE-X",
            "ssh.loglevel": "$6$X-PRIVATE-X$hash", "ssh.tmp.banner": "X-PRIVATE-X",
        })
        self.snap["filesystem"]["data"]["filesystem.files_without_owner"] = ["/home/X-PRIVATE-X"]
        self.snap["services"]["data"]["services.mta.smtp_listener_addresses[*]"] = ["192.0.2.30"]
        report = make_report(self.snap)
        rows = by_id(report)
        for rid in ("SSH-003", "SSH-005", "SSH-001", "SSH-013", "FS-001"):
            item = rows[rid]["conditions"]["C1"]
            self.assertIsNone(item["actual"])
            self.assertEqual(item["actual_state"], "REDACTED")
            self.assertIsInstance(item["matched"], bool)
        self.assertTrue(rows["SSH-005"]["conditions"]["C1"]["matched"])
        for token in ["X-PRIVATE-X", "192.0.2.30", ".tmp.banner"]:
            self.assertNotIn(token, json.dumps(report))
            self.assertNotIn(token, render_html(report))

    def test_successful_any_keeps_its_other_errors(self):
        block = self.snap["firewall"]
        block["data"]["firewall.ufw.default_routed_policy"] = "deny"
        block["data"]["firewall.ipv4_forwarding_enabled"] = None
        out = make_report({"firewall": block})
        self.assertEqual(out["summary"]["error_count"], 1)
        self.assertEqual(out["summary"]["success_rate"], 100)
        row = by_id(out)["FW-005"]
        self.assertIn("any", row["condition_tree"])
        self.assertEqual(row["status"], "SUCCESS")
        self.assertIsNone(row["conditions"]["C3"]["matched"])

    def test_partial_and_failed_modules_remain_distinct(self):
        a, b = self.snap["ssh"], self.snap["users"]
        a["status"] = "error"
        a["error"]["collector"].append("sshd: exit 1")
        b["status"] = "partial"
        b["error"]["parser"].append({"scope": "shadow", "exception": "ValueError", "message": "PRIVATE"})
        report = make_report({"ssh": a, "users": b})
        self.assertNotIn("PRIVATE", json.dumps(report))
        self.assertEqual(report["summary"]["pipeline_status"], "error")
        self.assertEqual(report["summary"]["modules"]["users"]["pipeline_status"], "partial")
        self.assertEqual(report["summary"]["error_count"], 2)
        self.assertEqual(report["errors"]["evidence"], [])
        self.assertEqual(report["summary"]["modules"]["ssh"]["fail"], 14)
        self.assertIsNone(by_id(report)["SSH-001"]["conditions"]["C1"]["actual"])

    def test_long_arrays_are_preserved(self):
        ids = list(range(2000))
        self.snap["users"]["data"]["users.users[*].uid"] = ids
        row = by_id(make_report({"users": self.snap["users"]}))["USR-001"]
        self.assertEqual(row["conditions"]["C1"]["actual"], ids)
        self.assertEqual(row["conditions"]["C1"]["item_count"], 2000)

    def test_no_modules_has_no_percentage(self):
        result = make_report({})
        self.assertIsNone(result["summary"]["success_rate"])
        self.assertEqual(result["results"], {})
        self.assertEqual(payload(render_html(result)), result)

    def test_script_boundary_and_html_json_parity(self):
        report = deepcopy(self.good)
        marker = "</script><img src=x onerror=alert(1)>&\u2028"
        report["metadata"]["hostname"] = marker
        report["results"]["ssh"][0]["recommendation"] = marker
        html = render_html(report)
        self.assertNotIn(marker, html)
        self.assertEqual(html.count("</script>"), 2)
        self.assertEqual(payload(html), report)
        self.assertNotIn("innerHTML", html)

    def test_pair_is_private_read_only_and_new_each_time(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder) / "reports"
            one = write_reports(self.good, directory)
            two = write_reports(self.good, directory)
            self.assertEqual(len(list(directory.iterdir())), 4)
            self.assertEqual(one["html"].stem, one["json"].stem)
            self.assertNotEqual(one["html"].stem, two["html"].stem)
            self.assertTrue(one["html"].name.startswith("audit_results_"))
            for path in (*one.values(), *two.values()):
                self.assertEqual(path.stat().st_mode & 0o777, 0o400)
            self.assertEqual(json.loads(one["json"].read_text()), payload(one["html"].read_text()))

    def test_rollback_on_second_publish_failure(self):
        link = os.link
        def fail_html(src, dst, **kw):
            if dst.endswith(".html"):
                raise PermissionError("denied")
            return link(src, dst, **kw)
        with tempfile.TemporaryDirectory() as folder, patch("os.link", side_effect=fail_html):
            with self.assertRaises(PermissionError):
                write_reports(self.good, folder)
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_refuse_output_directory_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "reports"
            target.symlink_to(folder)
            with self.assertRaises(OSError):
                write_reports(self.good, target)
            self.assertEqual(list(Path(folder).iterdir()), [target])
