"""Build display conditions from validated evidence without exporting arbitrary host strings."""
from ..common.evidence_keys import KEYS
from ..rule_engine.conditions import evaluate

_BOOL_WORDS = {"yes", "no"}
_STATES = {"active", "inactive", "failed", "disabled", "enabled", "enabled-runtime",
           "linked", "linked-runtime", "alias", "masked", "masked-runtime", "static",
           "indirect", "generated", "transient"}
_POLICIES = {"allow", "deny", "reject", "disabled", "unknown"}
_WORDS = {
    "ssh.permitrootlogin": _BOOL_WORDS | {"without-password", "prohibit-password", "forced-commands-only"},
    "ssh.ignorerhosts": _BOOL_WORDS | {"shosts-only"},
    "ssh.loglevel": {"QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"},
    "ssh.banner": {"none"},
    **{"ssh." + name: _BOOL_WORDS for name in ("disableforwarding", "gssapiauthentication",
                                              "hostbasedauthentication", "permitemptypasswords",
                                              "permituserenvironment", "usepam")},
    **{"firewall.ufw." + name: _STATES for name in ("status", "unit_active_state", "unit_enabled_state")},
    **{"firewall.ufw." + name: _POLICIES for name in ("default_incoming_policy", "default_outgoing_policy",
                                                     "default_routed_policy", "persistent_routed_default")},
    "filesystem.tmp_mount.options": {"ro", "rw", "nosuid", "suid", "nodev", "dev", "noexec", "exec",
                                     "relatime", "noatime", "noauto", "defaults", "strictatime"},
    "filesystem.files.shadow.existing[*].group": {"shadow", "root"},
    "filesystem.files.gshadow.existing[*].group": {"shadow", "root"},
}
_PACKAGES = {"apache2", "nginx", "samba", "telnetd", "telnetd-ssl", "tftpd-hpa", "vsftpd"}


def _safe(field, value, spec):
    if type(value) in (bool, int):
        return True
    if not isinstance(value, str):
        return False
    if spec.get("format") == "octal_mode":
        return len(value) <= 5
    if field.endswith((".decision", ".review_decision")):
        return value in {"approved", "rejected"}
    if field.endswith((".active_state", ".enabled_state")):
        return value in _STATES
    if field.endswith(".installed_packages"):
        return value in _PACKAGES
    return value in _WORDS.get(field, ())


def _display(module, field, value, spec):
    values = value if isinstance(value, list) else [value]
    if field in KEYS[module] and all(_safe(field, item, spec) for item in values):
        return "VALUE", value
    return "REDACTED", None


class ConditionLog:
    """The tree references one entry for each predicate, including repeated field names."""

    def __init__(self):
        self.results = {}

    def observe(self, module, rule, valid):
        conditions = {}

        def visit(node):
            for group in ("all", "any"):
                if group in node:
                    return {group: [visit(child) for child in node[group]]}
            field = node["field"]
            spec = rule["evidence_requirements"][field]
            key = f"C{len(conditions) + 1}"
            entry = {**node, "actual": None, "actual_state": "MISSING", "matched": None}
            if field in valid:
                value = valid[field]
                entry["actual_state"], entry["actual"] = _display(module, field, value, spec)
                if isinstance(value, list):
                    entry["item_count"] = len(value)
                entry["matched"] = evaluate(node, valid)
            conditions[key] = entry
            return key

        tree = visit(rule["security_conditions"])
        self.results[module, rule["id"]] = {"condition_tree": tree, "conditions": conditions}

    def finish(self, diagnostics):
        for issue in diagnostics:
            record = self.results[issue["module"], issue["rule_id"]]
            for item in record["conditions"].values():
                if item["field"] == issue["field"]:
                    item["actual_state"] = {"MISSING_FIELD": "MISSING", "NULL_VALUE": "NULL"}.get(
                        issue["code"], "INVALID")
        return self.results
