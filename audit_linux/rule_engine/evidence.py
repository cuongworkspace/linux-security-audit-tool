"""Per-rule evidence checks for the literal keys published by Final Snapshot V1."""
import re
from dataclasses import asdict, dataclass
from ipaddress import ip_address
from typing import Any

from ..common.evidence_keys import KEYS


@dataclass(frozen=True)
class EvidenceError:
    module: str
    rule_id: str
    field: str
    code: str
    actual: Any
    expected_type: str
    message: str


def _integer(value):
    if type(value) is int:
        return value
    if type(value) is str and re.fullmatch(r"-?[0-9]+", value):
        try:
            return int(value, 10)
        except ValueError:  # Interpreter limit on untrusted decimal strings.
            return None
    return None


def _ip(value):
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


# None cannot be a successful conversion for any type in the V1 schema.
TYPE_CONVERTERS = {
    "string": lambda value: value if type(value) is str else None,
    "integer": _integer,
    "boolean": lambda value: value if type(value) is bool else None,
    "array": lambda value: value if type(value) is list else None,
}
FORMAT_VALIDATORS = {
    "ip_address": _ip,
    "octal_mode": lambda value: bool(re.fullmatch(r"0*[0-7]{1,4}", value)),
}
REVIEW_SETS = {
    "filesystem.suid_sgid.review_items[*].decision",
    "services.listening_endpoint_reviews[*].decision",
}
TYPE_LABELS = {str: "string", bool: "boolean", int: "integer", float: "number",
               list: "array", dict: "object", type(None): "null"}


def _scalar(value, spec):
    """Return (converted, error code, safe reason). No value text enters diagnostics."""
    kind = spec["as"]
    converted = TYPE_CONVERTERS[kind](value)
    if converted is None:
        if kind == "integer" and type(value) is str:
            return None, "CONVERSION_FAILED", "Expected an ASCII base-10 integer."
        return None, "INVALID_TYPE", "Expected " + kind + "."
    if "format" in spec and not FORMAT_VALIDATORS[spec["format"]](converted):
        return None, "INVALID_FORMAT", "Expected format " + spec["format"] + "."
    if "enum" in spec and converted not in spec["enum"]:
        return None, "INVALID_ENUM", "Value is outside the declared enum."
    return converted, None, None


def _convert(field, raw, spec):
    projected = "[*]" in field
    if not projected and spec["as"] != "array":
        return _scalar(raw, spec)

    if TYPE_CONVERTERS["array"](raw) is None:
        return None, "INVALID_TYPE", "Expected a list of observations."
    if not projected and "items" not in spec:
        return list(raw), None, None

    item_spec = spec if projected else {"as": spec["items"]}
    converted = []
    for index, item in enumerate(raw):
        if item is None and field in REVIEW_SETS:
            return None, "INCOMPLETE_SCOPE", f"Missing review for observation [{index}]."
        value, code, message = _scalar(item, item_spec)
        if code:
            if not projected or code == "INVALID_TYPE":
                code = "INVALID_ITEM"
            return None, code, f"Item [{index}]: {message}"
        converted.append(value)
    return converted, None, None


# Only columns explicitly produced from one inventory. Never zip unrelated lists
# (in particular SMTP listeners and configured bind addresses).
_FIXED = ("passwd", "group", "shadow", "gshadow", "shells")
_COHORTS = {
    **{f"filesystem.files.{name}.existing[*]": f"filesystem.files.{name}.exists"
       for name in _FIXED},
    "filesystem.password_history.existing_files[*]": None,
    "filesystem.ssh_config.files[*]": "filesystem.ssh_config.main_exists",
    "filesystem.ssh_config.include_directories[*]": None,
    **{f"services.{service}.units[*]": None
       for service in ("apache2", "nginx", "vsftpd", "samba", "telnet", "tftpd_hpa")},
}
_CONFIGURED = {
    **{f"users.defaults.{name}.values[*]": f"users.defaults.{name}.configured"
       for name in ("min_days", "max_days", "warn_days", "inactive_days")},
    "filesystem.default_umask.assignments[*].mask": "filesystem.default_umask.configured",
}


def _scope(valid):
    """Only evaluate relationships supported by this rule's verified observations."""
    for field, flag in _CONFIGURED.items():
        if field in valid and flag in valid and valid[flag] != (len(valid[field]) > 0):
            yield field, "INCONSISTENT_EVIDENCE", f"Cardinality conflicts with {flag}."

    for prefix, exists in _COHORTS.items():
        columns = [k for k in valid if k.startswith(prefix + ".")]
        lengths = {len(valid[k]) for k in columns}
        if not columns:
            continue
        if len(lengths) != 1:
            for k in columns:
                yield k, "INCONSISTENT_EVIDENCE", "Projections of one inventory differ in length."
            continue
        size = lengths.pop()
        if exists == "filesystem.ssh_config.main_exists":
            if valid.get(exists) is True and size == 0:
                for k in columns:
                    yield k, "INCOMPLETE_SCOPE", "Inventory omits the known main SSH file."
        elif exists is not None and (size > 1 or (exists in valid and size != int(valid[exists]))):
            for k in columns:
                yield k, "INCONSISTENT_EVIDENCE", f"Single-file count conflicts with {exists}."
        elif prefix == "filesystem.password_history.existing_files[*]" and size > 2:
            for k in columns:
                yield k, "INCONSISTENT_EVIDENCE", "More observations than the two history targets."


def check_evidence(module, rule, data, errors):
    """Append at most one diagnostic per declaration and return only usable values."""
    valid = {}
    requirements = rule["evidence_requirements"]

    def report(field, code, message):
        actual = TYPE_LABELS.get(type(data[field]), "other") if field in data else "missing"
        kind = requirements[field]["as"]
        expected = f"array[{kind}]" if "[*]" in field else kind
        errors.append(asdict(EvidenceError(
            module, rule["id"], field, code, actual, expected, message
        )))

    for field, spec in requirements.items():
        if field not in data:
            report(field, "MISSING_FIELD", "Key is absent from module data.")
            continue
        raw = data[field]
        if raw is None:
            report(field, "NULL_VALUE", "No observation for this field.")
            continue
        value, code, message = _convert(field, raw, spec)
        if code:
            report(field, code, message)
        elif type(value) is list and not value and field not in KEYS.get(module, ()):
            # Only documented V1 fields have the Pipeline's verified-empty contract.
            report(field, "INCOMPLETE_SCOPE", "No empty-inventory contract for this field.")
        else:
            valid[field] = value

    for field, code, message in list(_scope(valid)):
        del valid[field]
        report(field, code, message)
    return valid
