"""Coordinate a single module: collect, parse, review, clean up, resolve status."""
import logging
import math
import re

from .admin_review import apply_reviews
from .common.evidence_keys import KEYS
from .parsers.extraction import FatalGroup, problem

LOG = logging.getLogger(__name__)
_HASH = re.compile(r"\$(?:[0-9]+[a-z]?|y|gy|argon2(?:id|i|d))\$[^\s:]+", re.I)


def collector_errors(records):
    if not isinstance(records, list) or any(not isinstance(r, str) for r in records):
        raise TypeError("Invalid collector error list")
    return [_HASH.sub("[redacted]", r) for r in records]


def check_public(value):
    if value is None or type(value) in (str, bool, int):
        return
    if isinstance(value, float) and math.isfinite(value):
        return
    if isinstance(value, list):
        for item in value:
            check_public(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or key in {"raw", "diagnostics"} or ".tmp." in key:
                raise TypeError("Internal key in structured evidence")
            check_public(item)
        return
    raise TypeError("Non-public value in evidence")


def run_module(module, collect, parse, *, reviewer=None):
    errors = {"collector": [], "parser": []}
    failed = {"status": "error", "data": {}, "error": errors}
    try:
        raw = collect()
    except Exception as exc:
        errors["collector"].append(f"collector: {type(exc).__name__}")
        return failed
    try:
        errors["collector"] = collector_errors(raw["error"])
        if raw["status"] == "error":
            return failed
        if raw["status"] not in {"success", "partial"}:
            raise ValueError("Invalid collector status")
        try:
            normalized = parse(raw, errors["parser"])
        except FatalGroup as exc:
            errors["parser"].append(exc.record)
            return failed
        except Exception as exc:
            errors["parser"].append(problem("parser", exc))
            return failed
        data = normalized["data"]
        if reviewer is not None:
            apply_reviews(module, data, normalized["diagnostics"].get("manual_review", ()), reviewer)
        cleaned = {key: data[key] for key in KEYS[module]}
        for value in cleaned.values():
            check_public(value)
        status = "partial" if raw["status"] == "partial" or errors["parser"] else "success"
        return {"status": status, "data": cleaned, "error": errors}
    except Exception as exc:
        LOG.warning("Module %s could not finalize output (%s)", module, type(exc).__name__)
        return failed
