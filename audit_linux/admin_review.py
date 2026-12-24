"""Prompt once per session and bind manual decisions to individual observations."""
import copy
import json
import logging
import os
import stat
import sys

from .common.evidence_keys import KEYS

LOG = logging.getLogger(__name__)
_FILES = "filesystem.suid_sgid.review_items[*].decision"
_ENDPOINTS = "services.listening_endpoint_reviews[*].decision"


def ask_review():
    if not sys.stdin.isatty():
        return False
    print("[?] Enable manual evidence review? [y/N]: ", end="", file=sys.stderr, flush=True)
    return sys.stdin.readline().strip().lower() in ("y", "yes")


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


def _file_identity(path):
    info = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or not info.st_mode & (stat.S_ISUID | stat.S_ISGID):
        return None
    return {"path": path, "device": info.st_dev, "inode": info.st_ino,
            "mode": oct(stat.S_IMODE(info.st_mode)), "uid": info.st_uid, "gid": info.st_gid,
            "size": info.st_size, "ctime_ns": info.st_ctime_ns, "mtime_ns": info.st_mtime_ns}


def _file_decision(callback, path):
    try:
        observed = _file_identity(path)
        if observed is None:
            return None
        answer = decision(callback, _FILES, observed)
        if _file_identity(path) == observed:
            return answer
    except OSError:
        pass
    LOG.warning("Unable to verify a privileged file during review. Decision skipped.")
    return None


def apply_reviews(module, data, requests, callback):
    for request in requests:
        key, tmp = request["evidence_key"], request["temporary_key"]
        if key not in KEYS[module] or not tmp.startswith(module + ".tmp."):
            raise ValueError("Invalid review target")
        if key == _FILES:
            data[key] = [_file_decision(callback, path) for path in data[tmp]]
        elif key == _ENDPOINTS:
            data[key] = [decision(callback, key, item) for item in data[tmp]]
        else:
            data[key] = decision(callback, key, data[tmp])


def console_review(key, payload):
    # Escape terminal control characters supplied by the local system.
    print("\n" + key, json.dumps(payload, ensure_ascii=True, indent=2), sep="\n", file=sys.stderr)
    if key == _FILES:
        print("Check the file's purpose and package integrity before approval.", file=sys.stderr)
    while True:
        print("[a] Approve · [r] Reject · [Enter] Skip: ", end="", file=sys.stderr, flush=True)
        answer = sys.stdin.readline().strip().lower()
        if answer in {"a", "r", ""}:
            return {"a": "approved", "r": "rejected", "": None}[answer]
