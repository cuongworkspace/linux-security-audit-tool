"""Evaluate a completed Snapshot. Operational failures are outside the public report."""
import logging
import re

from ..common import command_ids
from ..snapshot import rule_input
from .conditions import evaluate
from .evidence import check_evidence
from .registry import load_rules

LOG = logging.getLogger(__name__)
_STATUSES = {"success", "partial", "error"}
# Collector messages can include absolute paths and command arguments. Keep the
# fixed diagnostic part only, in the same order as the original module list.
_COLLECTOR_DETAILS = (
    "invalid device, inode or type", "not a regular file",
    "invalid NUL-delimited absolute path list", "invalid mount inventory",
    "incomplete or conflicting metadata", "invalid dpkg inventory row",
    "installed daemon has no exim4 or exim executable",
    "cannot read banner device, inode and file type", "banner is not a regular file",
    "opened banner is not a regular file", "banner device or inode differs from stat",
    "regular file or identity mismatch", "unsupported Include expansion",
    "invalid Include line", "unterminated quote", "dangling escape", "empty Include path",
    "missing Include path", "Include expects a file pattern",
)
_SOURCES = {v for k, v in vars(command_ids).items() if k.isupper() and isinstance(v, str)}
_SOURCES.update({"open", "close", "fstat", "collector", "sshd", "cat", "stat"})


class SnapshotError(ValueError):
    """The supplied module block is outside the Pipeline contract."""


class RuleEngineError(RuntimeError):
    """Unexpected session failure. The original exception is available as __cause__."""

    def __init__(self, stage, module, rule_id):
        self.stage = stage
        self.module = module
        self.rule_id = rule_id
        super().__init__(f"{stage} module={module} rule={rule_id}")


def _lists(record):
    if not isinstance(record, dict) or record.keys() != {"collector", "parser"}:
        raise SnapshotError("Invalid Pipeline error groups")
    collector, parser = record["collector"], record["parser"]
    if not isinstance(collector, list) or not isinstance(parser, list):
        raise SnapshotError("Pipeline diagnostics must be lists")
    return collector, parser


def check_pipeline_consistency(snapshot, selection):
    """Integration-only count check. Never copy, iterate or change success diagnostics."""
    if set(snapshot) != set(selection):
        raise SnapshotError("Snapshot differs from selected modules")
    for module in selection:
        block = snapshot[module]
        status = block["status"]
        if status not in _STATUSES:
            raise SnapshotError("Invalid Pipeline status")
        collector, parser = _lists(block["error"])
        counts = len(collector), len(parser)
        if (status == "success") != (sum(counts) == 0):
            LOG.warning("Pipeline status/error mismatch: module=%s status=%s collector=%d parser=%d",
                        module, status, *counts)


def _collector_message(text):
    """Keep source and failure category, excluding paths, command arguments and raw stderr."""
    if not isinstance(text, str):
        raise SnapshotError("Expected a Collector error string")
    source = text.partition(":")[0]
    if source.endswith("/sshd"):
        source = "sshd"
    if source not in _SOURCES:
        source = "collector"
    exit_code = re.search(r": exit (-?[0-9]{1,10})\Z", text)
    errno = re.search(r"\[Errno ([0-9]{1,6})\]", text)
    if exit_code:
        detail = "exit " + exit_code[1]
    elif errno:
        detail = "OS error " + errno[1]
    elif "timed out" in text or "timeout" in text.lower():
        detail = "timeout"
    elif source == "collector" and re.fullmatch(r"collector: [A-Za-z]+Error", text):
        return text
    else:
        # No free-form strings or command-line content from the host.
        detail = next((known for known in _COLLECTOR_DETAILS if known in text), "collection failed")
    return f"{source}: {detail}"


def _aggregate(errors, module, record):
    collector, parser = _lists(record)
    for text in collector:
        errors["collector"].append({"module": module, "message": _collector_message(text)})
    for entry in parser:
        if not isinstance(entry, dict) or any(
            not isinstance(entry.get(k), str) for k in ("scope", "exception", "message")
        ):
            raise SnapshotError("Invalid Parser error record")
        # The parser emits a fixed public message and program-defined scope and class.
        scope, kind = entry["scope"], entry["exception"]
        errors["parser"].append({
            "module": module,
            "scope": scope if re.fullmatch(r"[a-z0-9_.]{1,80}", scope) else "parser",
            "exception": kind if re.fullmatch(r"[A-Za-z0-9_]{1,80}", kind) else "Exception",
            "message": (entry["message"] if entry["message"] == "Cannot extract evidence."
                        else "Parser diagnostic omitted."),
        })


def run_rule_engine(snapshot, rules=None, *, on_evaluated=None):
    """Evaluate the selected rule files. Without rules, use the modules present in snapshot."""
    results = {}
    errors = {"collector": [], "parser": [], "evidence": []}
    stage, module, rule_id = "registry", None, None
    try:
        if rules is None:
            rules = load_rules(snapshot)
        for module, declarations in rules.items():
            stage, rule_id = "pipeline", None
            status = snapshot[module]["status"]
            if status not in _STATUSES:
                raise SnapshotError("Invalid Pipeline status")
            data = rule_input(snapshot, module, lambda name, record: _aggregate(errors, name, record))
            if status != "error" and not isinstance(data, dict):
                raise SnapshotError("Invalid module data")
            results[module] = []
            for rule in declarations:
                stage, rule_id = "rule", rule["id"]
                ok, valid = False, {}
                if status != "error":
                    stage = "evidence"
                    valid = check_evidence(module, rule, data, errors["evidence"])
                    stage = "conditions"
                    ok = evaluate(rule["security_conditions"], valid)
                if on_evaluated is not None:
                    stage = "report-conditions"
                    on_evaluated(module, rule, valid)
                stage = "result"
                results[module].append({"id": rule_id, "status": "SUCCESS" if ok else "FAIL",
                                        "reference": rule["reference"]})
    except Exception as exc:
        # Abort the incomplete session. No synthetic verdict or fourth error channel.
        raise RuleEngineError(stage, module, rule_id) from exc
    return {"results": results, "errors": errors}
