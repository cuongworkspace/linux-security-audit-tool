"""Boolean conditions on already verified values. No conversions or error recording."""
import operator
from ipaddress import ip_address


def _loopback(actual, expected):
    address = ip_address(actual)
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback is expected


def _subset(actual, allowed):
    return (int(actual, 8) & ~int(allowed, 8)) == 0


def _bits_set(actual, expected):
    mask = int(expected, 8)
    return (int(actual, 8) & mask) == mask


COMPARISON_OPERATORS = {
    "eq": operator.eq,
    "ne": operator.ne,
    "gt": operator.gt,
    "gte": operator.ge,
    "lte": operator.le,
    "in": lambda actual, expected: actual in expected,
    "contains": operator.contains,
    "unique": lambda actual, expected: (len(set(actual)) == len(actual)) is expected,
    "is_empty": lambda actual, expected: (len(actual) == 0) is expected,
    "mode_subset_of": _subset,
    "bits_all_set": _bits_set,
    "is_absolute_path": lambda actual, expected: actual.startswith("/") is expected,
    "is_loopback": _loopback,
}


def evaluate(node, valid_evidence):
    if "all" in node:
        return all(evaluate(child, valid_evidence) for child in node["all"])
    if "any" in node:
        return any(evaluate(child, valid_evidence) for child in node["any"])

    field = node["field"]
    if field not in valid_evidence:
        return False
    actual = valid_evidence[field]
    compare = COMPARISON_OPERATORS[node["operator"]]
    expected = node["expected"]
    if node.get("quantifier") == "all":
        return all(compare(item, expected) for item in actual)
    return compare(actual, expected)
