"""Audit local Linux configuration and write an offline HTML report and a JSON report."""
import argparse
import json
import math
import sys
from datetime import datetime, timezone

from audit_linux.admin_review import ask_review, console_review
from audit_linux.snapshot import MODULES, snapshot

up_module = dict.fromkeys(MODULES, True)


def selected_modules(flags):
    if set(flags) - MODULES.keys() or any(type(value) is not bool for value in flags.values()):
        raise ValueError("Expected known module names and Boolean flags")
    return tuple(name for name in MODULES if flags.get(name, False))


def options_for(argv):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("module", nargs="*", metavar="MODULE",
                     help="default: all. Select one or more of " + ", ".join(MODULES))
    interaction = cli.add_mutually_exclusive_group()
    interaction.add_argument("-b", "--batch", action="store_true", help="Skip manual review, never prompt")
    interaction.add_argument("--review", action="store_true", help="Request manual review on a terminal")
    cli.add_argument("-C", "--context", help="SSH Match context, e.g. user=alice,host=localhost,addr=127.0.0.1")
    cli.add_argument("-T", "--timeout", type=float, default=30, help="Seconds per command (default: 30)")
    cli.add_argument("-f", "--config", help="Path to the SSH server configuration")
    cli.add_argument("--sshd", help="Path to the local sshd executable")
    output = cli.add_mutually_exclusive_group()
    output.add_argument("--snapshot", action="store_true", help="Print snapshot only (may contain private data)")
    output.add_argument("--assess", action="store_true", help="Print compact engine JSON only, without report files")
    args = cli.parse_intermixed_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        cli.error("Timeout must be finite and positive")
    if args.module == ["all"]:
        flags = dict.fromkeys(MODULES, True)
    elif args.module:
        if any(name not in MODULES for name in args.module):
            cli.error("Use all alone or select known modules")
        flags = dict.fromkeys(args.module, True)
    else:
        flags = up_module
    try:
        selected = selected_modules(flags)
    except ValueError:
        cli.error("Invalid module selection")
    options = {m: {"timeout": args.timeout} for m in selected}
    ssh_options = {k: getattr(args, k) for k in ("sshd", "config", "context") if getattr(args, k) is not None}
    if ssh_options and "ssh" not in options:
        cli.error("SSH options require ssh or all")
    if "ssh" in options:
        options["ssh"].update(ssh_options)
    return args, selected, options


def show_result(report, paths):
    summary = report["summary"]
    for group in ("collector", "parser"):
        for entry in report["errors"][group]:
            scope = " / " + entry["scope"] if "scope" in entry else ""
            print(f"[{group}] {entry['module']}{scope}: {entry['message']}", file=sys.stderr)
    print(f"Pipeline: {summary['pipeline_status']}  |  Rules: {summary['total']}  |  "
          f"SUCCESS: {summary['success']}  |  FAIL: {summary['fail']}  |  Errors: {summary['error_count']}")
    for ext, path in paths.items():
        print(f"[SUCCESS] {ext.upper()} report saved: {path}")


def main(argv=None):
    args, selected, options = options_for(argv)
    files = not (args.assess or args.snapshot)
    started = datetime.now(timezone.utc)
    stage = "registry"
    try:
        if not args.snapshot:
            from audit_linux.rule_engine import check_pipeline_consistency, load_rules, load_sources, run_rule_engine
            rules = load_rules(selected)
            sources = load_sources() if selected else {}
        stage = "manual-review"
        if files:
            enabled = not args.batch and bool(selected) and (
                sys.stdin.isatty() if args.review else ask_review())
            if not enabled:
                print("Manual evidence review skipped.", file=sys.stderr)
            print("Collecting: " + ", ".join(selected), file=sys.stderr)
        else:
            enabled = args.review and sys.stdin.isatty()
        stage = "snapshot"
        data = snapshot(selection=selected, options=options, reviewer=console_review if enabled else None)
        status = {block["status"] for block in data.values()}
        if not args.snapshot:
            stage = "pipeline-contract"
            check_pipeline_consistency(data, selected)
        if files:
            from audit_linux.reporting.model import build_report
            from audit_linux.reporting.output import write_reports
            stage = "report"
            report = build_report(data, rules, sources, started=started, manual_review=enabled,
                                  batch=args.batch, timeout=args.timeout, custom_config=bool(args.config),
                                  custom_context=bool(args.context))
            stage = "save-reports"
            paths = write_reports(report)
            stage = "stdout"
            show_result(report, paths)
        else:
            stage = "assessment"
            payload = run_rule_engine(data, rules) if args.assess else data
            stage = "serialization"
            text = json.dumps(payload, indent=2, ensure_ascii=True, allow_nan=False)
            stage = "stdout"
            print(text)
    except Exception as exc:
        if stage in {"assessment", "report"}:
            from audit_linux.rule_engine import RuleEngineError
            if isinstance(exc, RuleEngineError):
                stage = f"{exc.stage} module={exc.module} rule={exc.rule_id}"
                exc = exc.__cause__ or exc
        print(f"Assessment aborted: stage={stage} type={type(exc).__name__}", file=sys.stderr)
        return 3
    return 1 if "error" in status else 2 if "partial" in status else 0


if __name__ == "__main__":
    raise SystemExit(main())
