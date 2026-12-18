"""Register module entry points and assemble independent results for the Rule Engine."""
import copy

from .collectors.filesystem_collector import collect_filesystem
from .collectors.firewall_collector import collect_firewall
from .collectors.services_collector import collect_services
from .collectors.ssh_collector import collect_ssh
from .collectors.users_collector import collect_users
from .parsers import (
    filesystem_parser as filesystem,
    firewall_parser as firewall,
    services_parser as services,
    ssh_parser as ssh,
    users_parser as users,
)
from .pipeline import run_module

MODULES = {"ssh": (collect_ssh, ssh.parse), "users": (collect_users, users.parse),
           "filesystem": (collect_filesystem, filesystem.parse), "firewall": (collect_firewall, firewall.parse),
           "services": (collect_services, services.parse)}


def snapshot(*, selection=None, options=None, reviewer=None):
    selected = tuple(MODULES) if selection is None else tuple(selection)
    output = {}
    for module in selected:
        collector, parser = MODULES[module]
        kwargs = dict((options or {}).get(module, {}))
        output[module] = run_module(module, lambda: collector(**kwargs), parser, reviewer=reviewer)
    return output


def rule_input(snapshot_data, module, report_errors):
    """Return an isolated working copy for an eligible module; the caller evaluates rules."""
    block = snapshot_data[module]
    if block["status"] != "success":
        report_errors(module, copy.deepcopy(block["error"]))
    if block["status"] == "error":
        return None
    return copy.deepcopy(block["data"])
