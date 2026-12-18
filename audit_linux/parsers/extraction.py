"""Source decoding, atomic extraction groups and manual review requests."""
import re
from contextlib import contextmanager
from subprocess import CompletedProcess

from audit_linux.common.evidence_keys import KEYS


class FatalGroup(Exception):
    def __init__(self, record):
        self.record = record


def problem(scope, exc):
    return {"scope": scope, "exception": type(exc).__name__, "message": "Cannot extract evidence."}


def result(raw, key):
    item = raw["data"].get(key)
    if item is not None and not isinstance(item, CompletedProcess):
        raise TypeError("Expected a command result")
    return item


def decode(value):
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "strict")
    raise TypeError("Expected command output")


def output(raw, key):
    cmd = result(raw, key)
    if cmd is not None and cmd.returncode == 0:
        return decode(cmd.stdout)
    return None


def absent(cmd):
    # Both stat collectors pass a single operand. Their C-locale diagnostic
    # identifies that operand, and errno is the final clause of the single line.
    if cmd is None or cmd.returncode == 0:
        return False
    argv = cmd.args
    if not isinstance(argv, (list, tuple)) or not argv or argv[0] != "stat":
        return False
    msg = decode(cmd.stderr).rstrip("\n")
    return msg == "stat: No such file or directory" or (
        "\n" not in msg and msg.startswith("stat: cannot stat") and msg.endswith(": No such file or directory"))


def consensus(values):
    if values and all(item == values[0] for item in values):
        return values[0]
    return None


class Extraction:
    def __init__(self, module, raw, errors):
        if not isinstance(raw["data"], dict):
            raise TypeError("Expected command table")
        self.module = module
        self.data = dict.fromkeys(KEYS[module])
        self.reviews = []
        self.errors = errors
        self.start = len(errors)
        self.committed = False

    @contextmanager
    def group(self, scope):
        values, reviews = {}, []
        try:
            yield values, reviews
        except (ValueError, TypeError, KeyError, IndexError, RecursionError) as exc:
            self.errors.append(problem(scope, exc))
        else:
            self.data.update(values)
            self.reviews.extend(reviews)
            if values:
                self.committed = True

    def finish(self):
        if len(self.errors) > self.start and not self.committed:
            raise FatalGroup(self.errors.pop())
        diagnostics = {"manual_review": self.reviews} if self.reviews else {}
        return {"data": self.data, "diagnostics": diagnostics}


def review(values, reviews, key, tmp, payload):
    values[tmp] = payload
    reviews.append({"evidence_key": key, "temporary_key": tmp})


PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9.+-]*")
DPKG_STATES = {"not-installed", "config-files", "half-installed", "unpacked",
               "half-configured", "triggers-awaited", "triggers-pending", "installed"}


def packages(text):
    rows = []
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) != 2 or not PACKAGE_RE.fullmatch(fields[0]) or fields[1] not in DPKG_STATES:
            raise ValueError("Malformed package inventory")
        rows.append(tuple(fields))
    return rows


def unit_states(text, expected):
    # Resolve by Id. A missing block leaves the aggregate unknown. A confirmed
    # not-found unit contributes no item to the collection of existing units.
    records = {}
    for block in re.split(r"\n\s*\n", text.strip()):
        if not block:
            continue
        properties = {}
        for line in block.splitlines():
            key, sep, value = line.partition("=")
            if not sep or key in properties:
                raise ValueError("Malformed property block")
            properties[key] = value
        name = properties.get("Id")
        if name not in expected or name in records:
            return None, None
        records[name] = properties
    if set(records) != set(expected) or any(not rec.get("LoadState") for rec in records.values()):
        return None, None
    present = [r for r in records.values() if r["LoadState"] != "not-found"]
    if any(r["LoadState"] not in {"loaded", "masked"} for r in present):
        return None, None

    def project(name):
        fields = [r.get(name) for r in present]
        return fields if all(fields) else None
    return project("UnitFileState"), project("ActiveState")
