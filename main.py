"""Emit the V1 snapshot, or use --assess to evaluate the selected modules."""
import argparse
import json
import math
import sys

from audit_linux.admin_review import console_review
from audit_linux.snapshot import MODULES, snapshot

# Defaults for --assess without positional arguments. Explicit CLI selection overrides them.
up_module = dict.fromkeys(MODULES, True)


def selected_modules(flags):
    if set(flags) - MODULES.keys() or any(type(value) is not bool for value in flags.values()):
        raise ValueError("Expected known module names and Boolean flags")
    return tuple(name for name in MODULES if flags.get(name, False))


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("module", nargs="*", metavar="MODULE",
                     help="all or one or more of " + ", ".join(MODULES))
    cli.add_argument("--assess", action="store_true", help="Emit Rule Engine results and errors")
    cli.add_argument("--timeout", type=float, default=30, help="Seconds per command")
    cli.add_argument("--sshd", help="Path to sshd")
    cli.add_argument("--config", help="sshd configuration file")
    cli.add_argument("--context", help="sshd Match context")
    cli.add_argument("--review", action="store_true", help="Review available evidence interactively")
    args = cli.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        cli.error("--timeout requires a finite positive value")
    if not args.assess and not args.module:
        cli.error("Specify a module or use --assess")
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
        cli.error("Invalid up_module selection")
    options = {m: {"timeout": args.timeout} for m in selected}
    ssh_options = {k: getattr(args, k) for k in ("sshd", "config", "context") if getattr(args, k) is not None}
    if ssh_options and "ssh" not in options:
        cli.error("SSH options require ssh or all")
    if "ssh" in options:
        options["ssh"].update(ssh_options)

    stage = "registry"
    try:
        if args.assess:
            # Keep the original snapshot-only CLI independent of YAML packages.
            from audit_linux.rule_engine import (RuleEngineError, check_pipeline_consistency,
                                                 load_rules, load_sources, run_rule_engine)
            rules = load_rules(selected)
            if selected:
                load_sources()  # Read the shared registry once; results retain only the Source ID.
        stage = "snapshot"
        data = snapshot(selection=selected, options=options, reviewer=console_review if args.review else None)
        report = data
        if args.assess:
            stage = "pipeline-contract"
            check_pipeline_consistency(data, selected)
            stage = "assessment"
            report = run_rule_engine(data, rules)
        stage = "serialization"
        statuses = {block["status"] for block in data.values()}
        payload = json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False)
        stage = "stdout"
        print(payload)
    except Exception as exc:
        # Operational diagnostic only: no raw exception text, credentials, or fake audit result.
        if stage == "assessment" and isinstance(exc, RuleEngineError):
            stage = f"{exc.stage} module={exc.module} rule={exc.rule_id}"
            exc = exc.__cause__ or exc
        print(f"Assessment aborted: stage={stage} type={type(exc).__name__}", file=sys.stderr)
        return 3
    return 1 if "error" in statuses else 2 if "partial" in statuses else 0


if __name__ == "__main__":
    raise SystemExit(main())
