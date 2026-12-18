"""Apply review decisions and provide the console review interaction."""
import copy
import json
import logging

from .common.evidence_keys import KEYS

LOG = logging.getLogger(__name__)


def decision(callback, key, payload):
    try:
        answer = callback(key, copy.deepcopy(payload))
        if answer in ("accepted", "approved"):
            return "approved"
        if answer == "rejected":
            return "rejected"
        if answer is not None and answer != "skip":
            LOG.warning("Unknown manual decision for %s", key)
    except Exception:
        LOG.warning("Manual review interrupted for %s", key)
    return None


def apply_reviews(module, data, requests, callback):
    for request in requests:
        key, tmp = request["evidence_key"], request["temporary_key"]
        if key not in KEYS[module] or not tmp.startswith(module + ".tmp."):
            raise ValueError("Invalid review target")
        if key == "services.listening_endpoint_reviews[*].decision":
            data[key] = [decision(callback, key, item) for item in data[tmp]]
        else:
            data[key] = decision(callback, key, data[tmp])


def console_review(key, payload):
    import sys
    # JSON escape all control characters including terminal escapes and bidi.
    print(key, json.dumps(payload, ensure_ascii=True), file=sys.stderr)
    while True:
        print("[a] Duyệt · [r] Từ chối · [Enter] Bỏ qua: ", end="", file=sys.stderr, flush=True)
        line = sys.stdin.readline()
        answer = line.strip().lower()
        if answer in {"a", "r", ""}:
            return {"a": "approved", "r": "rejected", "": None}[answer]
