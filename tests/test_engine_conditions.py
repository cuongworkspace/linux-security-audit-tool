import unittest
from unittest.mock import patch

from audit_linux.rule_engine.conditions import COMPARISON_OPERATORS, evaluate
from audit_linux.rule_engine import load_rules, run_rule_engine


def leaf(field, op="eq", expected=True, **extra):
    return {"field": field, "operator": op, "expected": expected, **extra}


class ComparatorTests(unittest.TestCase):
    def test_true_and_false_for_every_operator_and_boundaries(self):
        cases = {
            "eq": [("No", "No", True), ("No", "no", False)],
            "ne": [(False, True, True), (4, 4, False)],
            "gt": [(1, 0, True), (0, 0, False), (-1, 0, False)],
            "gte": [(1, 1, True), (0, 1, False)],
            "lte": [(45, 45, True), (46, 45, False)],
            "in": [("INFO", ["INFO", "VERBOSE"], True), ("info", ["INFO"], False)],
            "contains": [(["nosuid", "nodev"], "nodev", True), (["nodevice"], "nodev", False)],
            "is_empty": [([], True, True), ("", False, False), (["x"], False, True), (" ", True, False)],
            "unique": [([], True, True), ([1, 2, 1], True, False), (["x", "x"], False, True),
                       ([1, 2], False, False)],
            "mode_subset_of": [("0640", "0640", True), ("0604", "0640", False), ("0600", "0640", True)],
            "bits_all_set": [("1777", "1000", True), ("0040", "0027", False), ("0027", "0027", True)],
            "is_absolute_path": [("/", True, True), ("rel", True, False), ("rel", False, True)],
            "is_loopback": [("127.255.255.255", True, True), ("128.0.0.0", True, False),
                            ("::1", True, True), ("::", True, False), ("0.0.0.0", False, True),
                            ("::ffff:127.0.0.2", True, True), ("::ffff:192.0.2.1", False, True)],
        }
        self.assertEqual(set(cases), COMPARISON_OPERATORS.keys())
        for op, rows in cases.items():
            for value, expected, result in rows:
                with self.subTest(op=op, value=value, expected=expected):
                    self.assertIs(evaluate(leaf("k", op, expected), {"k": value}), result)

    def test_quantifier_all_empty_and_boundary(self):
        cond = leaf("ids[*]", "gte", 1, quantifier="all")
        for values, expected in [([], True), ([1, 1, 2], True), ([1, 0, 2], False)]:
            self.assertIs(evaluate(cond, {"ids[*]": values}), expected)

    def test_missing_field_does_not_call_comparator(self):
        with patch.dict(COMPARISON_OPERATORS, {"eq": self.fail}):
            self.assertFalse(evaluate(leaf("a"), {}))

    def test_nested_mixed_logic_and_short_circuit(self):
        node = {"all": [{"any": [leaf("a"), leaf("b")]}, leaf("c")]}
        self.assertTrue(evaluate(node, {"b": True, "c": True}))
        self.assertFalse(evaluate(node, {"a": True}))
        self.assertFalse(evaluate(node, {"a": False, "c": True}))
        with patch.dict(COMPARISON_OPERATORS, {"ne": self.fail}):
            self.assertTrue(evaluate({"any": [leaf("a"), leaf("b", "ne")]}, {"a": True, "b": False}))

    def test_expected_is_not_converted(self):
        self.assertFalse(evaluate(leaf("x", "eq", "4"), {"x": 4}))

    def test_fw005_success_retains_errors_in_unused_branch(self):
        rule = next(r for r in load_rules(["firewall"])["firewall"] if r["id"] == "FW-005")
        for policy, forwarding, persistent, status, codes in (
            ("deny", None, "deny", "SUCCESS", ["NULL_VALUE"]),
            ("deny", None, None, "SUCCESS", ["NULL_VALUE", "NULL_VALUE"]),
            ("disabled", False, "deny", "SUCCESS", []),
            ("disabled", True, "deny", "FAIL", []),
            ("disabled", "false", "deny", "FAIL", ["INVALID_TYPE"]),
            (None, True, "deny", "FAIL", ["NULL_VALUE"]),
        ):
            with self.subTest(policy=policy, forwarding=forwarding, persistent=persistent):
                data = {"firewall.ufw.default_routed_policy": policy,
                        "firewall.ipv4_forwarding_enabled": forwarding,
                        "firewall.ufw.persistent_routed_default": persistent}
                out = run_rule_engine({"firewall": {"status": "success", "data": data}},
                                      {"firewall": [rule]})
                self.assertEqual(out["results"]["firewall"], [
                    {"id": "FW-005", "reference": "SRC-FW-005", "status": status}])
                self.assertEqual([e["code"] for e in out["errors"]["evidence"]], codes)

    def test_shared_declaration_error_is_reported_only_once(self):
        rule = next(r for r in load_rules(["ssh"])["ssh"] if r["id"] == "SSH-012")
        out = run_rule_engine({"ssh": {"status": "success", "data": {}}}, {"ssh": [rule]})
        self.assertEqual(out["results"]["ssh"][0]["status"], "FAIL")
        self.assertEqual(len(out["errors"]["evidence"]), 1)
