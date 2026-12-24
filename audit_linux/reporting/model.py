"""Produce one report model shared by JSON, HTML and CSV."""
import platform
from datetime import datetime, timezone

from ..rule_engine import run_rule_engine
from .catalog import load_catalog
from .conditions import ConditionLog


def system_info():
    try:
        version = platform.freedesktop_os_release()
    except (OSError, ValueError):
        version = {}
    return {"os": version.get("ID", "linux"), "os_version": version.get("VERSION_ID", "unknown"),
            "os_name": version.get("PRETTY_NAME", platform.system()), "kernel": platform.release(),
            "architecture": platform.machine(), "hostname": platform.node()}


def timestamp(instant):
    return instant.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _counts(rows, statuses, errors):
    total = len(rows)
    success = sum(row["status"] == "SUCCESS" for row in rows)
    pipeline = next((s for s in ("error", "partial") if s in statuses), "success")
    return {"total": total, "success": success, "fail": total - success,
            "success_rate": round(100 * success / total, 2) if total else None,
            "pipeline_status": pipeline, "error_count": sum(errors.values()), "error_counts": errors}


def build_report(snapshot, rules, sources, *, started, manual_review, batch, timeout,
                 custom_config=False, custom_context=False):
    catalog = load_catalog(rules, sources)
    log = ConditionLog()
    outcome = run_rule_engine(snapshot, rules, on_evaluated=log.observe)
    errors = outcome["errors"]
    details = log.finish(errors["evidence"])
    groups = outcome["results"]
    modules = {}
    for module, rows in groups.items():
        for row in rows:
            row.update(catalog[row["reference"]])
            row.update(details[module, row["id"]])
        counts = {kind: sum(e["module"] == module for e in items) for kind, items in errors.items()}
        modules[module] = _counts(rows, [snapshot[module]["status"]], counts)
    summary = _counts([r for rows in groups.values() for r in rows],
                      {m["pipeline_status"] for m in modules.values()},
                      {kind: len(items) for kind, items in errors.items()})
    summary["modules"] = modules
    finished = datetime.now(timezone.utc)
    metadata = {**system_info(), "started_at": timestamp(started), "finished_at": timestamp(finished),
                "duration_seconds": round(max(0, (finished - started).total_seconds()), 3),
                "modules": list(groups), "batch": batch, "manual_review": manual_review,
                "command_timeout_seconds": timeout, "custom_ssh_config": custom_config,
                "custom_ssh_context": custom_context}
    return {"metadata": metadata, "summary": summary, "results": groups, "errors": errors}
