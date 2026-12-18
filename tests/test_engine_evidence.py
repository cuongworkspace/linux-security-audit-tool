import json
import unittest
from copy import deepcopy

from audit_linux.rule_engine.evidence import check_evidence


class EvidenceTests(unittest.TestCase):
    def check(self, declarations, values, module="ssh"):
        snapshot = deepcopy(values)
        errors = []
        valid = check_evidence(module, {"id": "TEST-001", "evidence_requirements": declarations},
                               values, errors)
        self.assertEqual(values, snapshot)
        self.assertEqual(len(errors), len({e["field"] for e in errors}))
        for e in errors:
            self.assertEqual(set(e), {"module", "rule_id", "field", "code", "actual",
                                      "expected_type", "message"})
            self.assertEqual((e["module"], e["rule_id"]), (module, "TEST-001"))
            self.assertNotIn(e["field"], valid)
            self.assertTrue(e["message"])
        return valid, {e["field"]: e["code"] for e in errors}

    def one(self, actual, kind, **kw):
        valid, errors = self.check({"f": {"as": kind, **kw}}, {"f": actual})
        return valid.get("f"), errors.get("f")

    def test_missing_null_false_zero_and_empty_values(self):
        decl = {k: {"as": t} for k, t in [("missing", "string"), ("null", "integer"),
                ("false", "boolean"), ("zero", "integer"), ("text", "string"), ("dict", "array"),
                ("ssh.access_control.directives", "array")]}
        data = {"null": None, "false": False, "zero": 0, "text": "", "dict": {},
                "ssh.access_control.directives": []}
        valid, errors = self.check(decl, data)
        self.assertEqual(errors, {"missing": "MISSING_FIELD", "null": "NULL_VALUE", "dict": "INVALID_TYPE"})
        self.assertEqual(valid, {"false": False, "zero": 0, "text": "", "ssh.access_control.directives": []})
        self.assertIs(valid["false"], False)
        self.assertIs(type(valid["zero"]), int)

    def test_strict_integer_conversion(self):
        for raw, expected in [("0", 0), ("-0", 0), ("-01", -1), ("008", 8), (-2, -2)]:
            with self.subTest(raw=raw):
                self.assertEqual(self.one(raw, "integer"), (expected, None))
        for raw in ("", "+1", "2.5", " 1", "2\n", "1_2", "１２", "١", "0xf", "--1"):
            with self.subTest(raw=raw):
                self.assertEqual(self.one(raw, "integer"), (None, "CONVERSION_FAILED"))
        for raw in (False, True, 1.0, {}, [], b"1"):
            self.assertEqual(self.one(raw, "integer"), (None, "INVALID_TYPE"))

    def test_boolean_does_not_coerce(self):
        for value in ("no", "yes", "true", "false", "0", 0, 1, []):
            self.assertEqual(self.one(value, "boolean"), (None, "INVALID_TYPE"))
        self.assertIs(self.one(True, "boolean")[0], True)

    def test_exact_strings_and_enum_after_conversion(self):
        self.assertEqual(self.one(" A ", "string"), (" A ", None))
        self.assertEqual(self.one(6, "string"), (None, "INVALID_TYPE"))
        self.assertEqual(self.one(" A ", "string", enum=["A"]), (None, "INVALID_ENUM"))
        self.assertEqual(self.one("08", "integer", enum=[8]), (8, None))
        self.assertEqual(self.one("09", "integer", enum=[8]), (None, "INVALID_ENUM"))

    def test_octal_mode(self):
        for mode in ("0", "7777", "07777", "000000644", "0644"):
            self.assertEqual(self.one(mode, "string", format="octal_mode"), (mode, None))
        for mode in ("", "10000", "0o644", "644\n", "0899", " 0700"):
            self.assertEqual(self.one(mode, "string", format="octal_mode"), (None, "INVALID_FORMAT"))

    def test_ip_address(self):
        for value in ("::", "2001:db8::2", "::ffff:127.0.0.1", "192.0.2.1"):
            self.assertEqual(self.one(value, "string", format="ip_address"), (value, None))
        for value in ("[::1]", "192.0.2.1:25", "300.1.2.3", "*", "localhost", "all"):
            self.assertEqual(self.one(value, "string", format="ip_address"), (None, "INVALID_FORMAT"))

    def test_direct_array_items_and_no_reconstruction(self):
        self.assertEqual(self.one('["rw"]', "array"), (None, "INVALID_TYPE"))
        self.assertEqual(self.one([1, "01", -1], "array", items="integer"), ([1, 1, -1], None))
        self.assertEqual(self.one([1, True, 2], "array", items="integer"), (None, "INVALID_ITEM"))
        self.assertEqual(self.one(["1", None], "array", items="string"), (None, "INVALID_ITEM"))
        self.assertEqual(self.one([False], "array", items="boolean"), ([False], None))

    def test_no_contract_for_empty_collection(self):
        self.assertEqual(self.one([], "array"), (None, "INCOMPLETE_SCOPE"))

    def test_literal_projection_order_duplicates_and_copy(self):
        k = "users.users[*].uid"
        source = {k: ["03", "2", "03", "0"]}
        valid, errors = self.check({k: {"as": "integer"}}, source, "users")
        self.assertEqual(valid[k], [3, 2, 3, 0])
        self.assertFalse(errors)
        valid[k].append(20)
        self.assertEqual(source[k], ["03", "2", "03", "0"])

    def test_one_bad_element_rejects_entire_projection(self):
        k = "users.users[*].uid"
        for raw, error in [("1", "INVALID_TYPE"), ([1, None, 2], "INVALID_ITEM"),
                           ([0, False], "INVALID_ITEM"), (["x", 0], "CONVERSION_FAILED")]:
            self.assertEqual(self.check({k: {"as": "integer"}}, {k: raw}, "users"), ({}, {k: error}))

    def test_projection_format_and_enum(self):
        self.assertEqual(self.check({"a[*]": {"as": "string", "format": "ip_address"},
                                     "d[*]": {"as": "string", "enum": ["approved", "rejected"]}},
                                    {"a[*]": ["::1", "bad"], "d[*]": ["approved", "pending"]}),
                         ({}, {"a[*]": "INVALID_FORMAT", "d[*]": "INVALID_ENUM"}))

    def test_review_scope_is_not_a_generic_null(self):
        for module, field in [("services", "services.listening_endpoint_reviews[*].decision"),
                              ("filesystem", "filesystem.suid_sgid.review_items[*].decision")]:
            spec = {field: {"as": "string", "enum": ["approved", "rejected"]}}
            for value, code in [(None, "NULL_VALUE"), (["approved", None], "INCOMPLETE_SCOPE")]:
                self.assertEqual(self.check(spec, {field: value}, module), ({}, {field: code}))
            self.assertEqual(self.check(spec, {field: []}, module), ({field: []}, {}))

    def test_known_file_and_missing_observation(self):
        flag = "filesystem.ssh_config.main_exists"
        col = "filesystem.ssh_config.files[*].mode"
        spec = {flag: {"as": "boolean"}, col: {"as": "string"}}
        self.assertEqual(self.check(spec, {flag: True, col: []}, "filesystem"),
                         ({flag: True}, {col: "INCOMPLETE_SCOPE"}))
        self.assertEqual(self.check(spec, {flag: True, col: None}, "filesystem"),
                         ({flag: True}, {col: "NULL_VALUE"}))

    def test_fixed_file_existence_and_column_agreement(self):
        flag = "filesystem.files.passwd.exists"
        col = "filesystem.files.passwd.existing[*].uid"
        spec = {flag: {"as": "boolean"}, col: {"as": "integer"}}
        for existence, observations in [(True, []), (False, [0]), (True, [0, 1])]:
            self.assertEqual(self.check(spec, {flag: existence, col: observations}, "filesystem"),
                             ({flag: existence}, {col: "INCONSISTENT_EVIDENCE"}))
        data = {flag: False, col: []}
        self.assertEqual(self.check(spec, data, "filesystem"), (data, {}))

    def test_parallel_unit_columns_must_have_identical_lengths(self):
        a = "services.apache2.units[*].enabled_state"
        b = "services.apache2.units[*].active_state"
        spec = {a: {"as": "string"}, b: {"as": "string"}}
        self.assertEqual(self.check(spec, {a: ["enabled"], b: []}, "services"),
                         ({}, {a: "INCONSISTENT_EVIDENCE", b: "INCONSISTENT_EVIDENCE"}))

    def test_independent_collections_are_not_joined(self):
        a, b = "services.mta.smtp_listener_addresses[*]", "services.mta.config_bind_addresses[*]"
        data = {a: ["127.0.0.1"], b: []}
        self.assertEqual(self.check({k: {"as": "string"} for k in data}, data, "services"), (data, {}))

    def test_defaults_preserve_repeated_assignments(self):
        k, flag = "users.defaults.min_days.values[*]", "users.defaults.min_days.configured"
        spec = {k: {"as": "integer"}, flag: {"as": "boolean"}}
        valid, errors = self.check(spec, {k: [2, 2], flag: True}, "users")
        self.assertEqual(valid[k], [2, 2])
        self.assertFalse(errors)
        self.assertEqual(self.check(spec, {k: [2], flag: False}, "users")[1][k], "INCONSISTENT_EVIDENCE")

    def test_public_diagnostic_contains_no_actual_value(self):
        errors = []
        rule = {"id": "SSH-002", "evidence_requirements": {"ssh.maxauthtries": {"as": "integer"}}}
        check_evidence("ssh", rule, {"ssh.maxauthtries": "$6$salt$SECRET_MARKER"}, errors)
        self.assertEqual(errors[0]["actual"], "string")
        self.assertNotIn("SECRET_MARKER", json.dumps(errors))
