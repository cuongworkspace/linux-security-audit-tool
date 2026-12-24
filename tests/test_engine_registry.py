"""Development-only inventory checks and whole-registry acceptance cases."""
import csv
import hashlib
import json
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import jsonschema
import yaml

from audit_linux.common.evidence_keys import KEYS
from audit_linux.rule_engine import load_rules, load_sources, run_rule_engine
from audit_linux.rule_engine import registry
from audit_linux.rule_engine.conditions import COMPARISON_OPERATORS
from audit_linux.snapshot import MODULES

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def fixture_snapshot():
    """Use documented illustration values only in tests. A projection example is one item."""
    parameters = yaml.safe_load((ROOT / "parameters/snapshot_parameters.yaml").read_text("utf-8"))
    snapshot = {}
    for module, rules in parameters["modules"].items():
        data = {}
        for rule in rules:
            for item in rule["fields"]:
                key = item["field_name"]
                value = item["example"]
                data[key] = [value] if "[*]" in key else value
        snapshot[module] = {"status": "success", "data": data, "error": {"collector": [], "parser": []}}
    return snapshot


def leaves(node):
    if "field" in node:
        yield node
    else:
        for child in next(iter(node.values())):
            yield from leaves(child)


def by_id(output):
    return {item["id"]: item for group in output["results"].values() for item in group}


class RegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules(MODULES)
        cls.sources = load_sources()
        cls.snap = fixture_snapshot()
        cls.original = json.loads((FIXTURES / "original_registry.json").read_text("utf-8"))

    def test_bundled_yaml_is_byte_identical_to_baseline(self):
        actual = {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in (ROOT / "registry").rglob("*.yaml")}
        self.assertEqual(actual, self.original["sha256"])

    def test_definition_schema_and_operators(self):
        schema = json.loads((registry.ROOT / "schemas/rule.schema.json").read_text("utf-8"))
        self.assertEqual(set(schema["$defs"]["leaf"]["properties"]["operator"]["enum"]),
                         set(COMPARISON_OPERATORS))
        used = set()
        for group in self.rules.values():
            jsonschema.validate(group, schema)
            for rule in group:
                conditions = list(leaves(rule["security_conditions"]))
                self.assertEqual(set(rule["evidence_requirements"]), {c["field"] for c in conditions})
                used.update(c["operator"] for c in conditions)
        self.assertEqual(used, set(COMPARISON_OPERATORS))
        jsonschema.validate(self.sources, json.loads(
            (registry.ROOT / "schemas/source.schema.json").read_text("utf-8")))

    def test_id_module_source_and_key_sets(self):
        ids, refs = [], []
        for m, group in self.rules.items():
            self.assertEqual({k for r in group for k in r["evidence_requirements"]}, set(KEYS[m]))
            for rule in group:
                ref = rule["reference"]
                ids.append(rule["id"])
                refs.append(ref)
                self.assertEqual(self.sources[ref]["title"], rule["title"])
                self.assertEqual([m, ref], self.original["rules"][rule["id"]])
        self.assertCountEqual(ids, list(self.original["rules"]))
        self.assertCountEqual(refs, list(self.sources))
        self.assertEqual(len({(s["document"], s["version"], s["recommendation"])
                              for s in self.sources.values()}), len(refs))

    def test_parameters_mapping_and_rule_fields_agree(self):
        def records(path):
            with (ROOT / path).open(encoding="utf-8-sig", newline="") as stream:
                return list(csv.DictReader(stream))
        pairs = {(r["id"], field) for group in self.rules.values()
                 for r in group for field in r["evidence_requirements"]}
        actual = []
        for row in records("parameters/snapshot_parameters.csv"):
            if row["rule_id"]:
                rid = row["rule_id"]
            actual.append((rid, row["field_name"]))
        self.assertCountEqual(actual, pairs)
        self.assertCountEqual([(rid, row["official_evidence_key"])
                               for row in records("parameters/evidence_mapping.csv")
                               for rid in row["rule_ids"].split()], pairs)
        self.assertCountEqual([(rid, row["evidence_key"])
                               for row in records("parameters/evidence_requirements.csv")
                               for rid in row["rule_ids"].split(";")], pairs)

    def test_subset_only_reads_requested_files(self):
        with patch.object(registry, "_read", wraps=registry._read) as read:
            load_rules(["users", "firewall"])
            self.assertEqual([c.args[0].name for c in read.call_args_list], ["users.yaml", "firewall.yaml"])

    def test_empty_selection_and_invalid_paths(self):
        with patch.object(registry, "_read") as read:
            self.assertEqual(load_rules([]), {})
            for modules in (["ssh", "ssh"], ["../bad"], ["unknown"]):
                with self.assertRaises(ValueError):
                    load_rules(modules)
            read.assert_not_called()

    def test_loader_rejects_non_data_tags(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.yaml"
            path.write_text("!!python/tuple [1,2]", encoding="utf-8")
            with self.assertRaises(yaml.YAMLError):
                registry._read(path)

    def test_all_parameter_examples_pass_and_are_immutable(self):
        snap, rules = deepcopy(self.snap), deepcopy(self.rules)
        out = run_rule_engine(snap, rules)
        self.assertEqual(out["errors"], {"collector": [], "parser": [], "evidence": []})
        self.assertEqual(set(out), {"results", "errors"})
        self.assertEqual(json.loads(json.dumps(out, allow_nan=False)), out)
        self.assertEqual(snap, self.snap)
        self.assertEqual(rules, self.rules)
        self.assertEqual(set(out["results"]), set(MODULES))
        for m, group in rules.items():
            self.assertEqual(out["results"][m], [
                {"id": r["id"], "reference": r["reference"], "status": "SUCCESS"} for r in group])

    def test_every_rule_fails_on_its_own_valid_counterexample(self):
        cases = json.loads((FIXTURES / "rule_failures.json").read_text("utf-8"))
        self.assertEqual(set(cases), set(self.original["rules"]))
        for rid, (key, value) in cases.items():
            with self.subTest(rule=rid):
                module, ref = self.original["rules"][rid]
                snap = deepcopy(self.snap)
                snap[module]["data"][key] = value
                out = run_rule_engine(snap, self.rules)
                failed = [r for r in by_id(out).values() if r["status"] == "FAIL"]
                self.assertEqual(failed, [{"id": rid, "reference": ref, "status": "FAIL"}])
                self.assertFalse(any(out["errors"].values()))

    def test_no_usable_evidence_yields_one_error_per_declaration(self):
        snap = deepcopy(self.snap)
        for block in snap.values():
            block["data"] = {}
        out = run_rule_engine(snap, self.rules)
        self.assertEqual(len(by_id(out)), len(self.original["rules"]))
        self.assertEqual({r["status"] for r in by_id(out).values()}, {"FAIL"})
        expected = [(m, r["id"], key) for m, group in self.rules.items()
                    for r in group for key in r["evidence_requirements"]]
        self.assertCountEqual([(e["module"], e["rule_id"], e["field"])
                               for e in out["errors"]["evidence"]], expected)

    def test_order_independence_including_shared_fields(self):
        snap = deepcopy(self.snap)
        del snap["filesystem"]["data"]["filesystem.tmp_mount.options"]
        snap["ssh"]["data"]["ssh.maxauthtries"] = "9"
        original = run_rule_engine(snap, self.rules)
        other = run_rule_engine(snap, {m: group[::-1] for m, group in self.rules.items()})
        self.assertEqual(by_id(original), by_id(other))
        self.assertCountEqual(original["errors"]["evidence"], other["errors"]["evidence"])
        self.assertEqual(len(original["errors"]["evidence"]), 3)
