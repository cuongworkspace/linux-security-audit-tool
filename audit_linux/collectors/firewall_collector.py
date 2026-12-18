"""Collect raw UFW status, package, service and forwarding evidence."""

import os
import subprocess

from audit_linux.common.command_ids import (
    FW_UFW_STATUS,
    FW_PACKAGES,
    FW_UFW_SERVICE,
    FW_IP_FORWARD,
    FW_DEFAULT_FORWARD_POLICY,
)


def _run(command_id, args, errors, timeout):
    """Run one source with the C locale and record any execution failure."""
    try:
        result = subprocess.run(
            args, capture_output=True, check=False, timeout=timeout,
            env={**os.environ, "LC_ALL": "C", "LANGUAGE": "C"},
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        errors.append(f"{command_id}: {exc}")
        return None
    if result.returncode != 0:
        errors.append(f"{command_id}: exit {result.returncode}")
    return result


def collect_firewall(*, timeout=30):
    """Attempt all five sources in order and return their original results."""
    data = {
        FW_UFW_STATUS: None,
        FW_PACKAGES: None,
        FW_UFW_SERVICE: None,
        FW_IP_FORWARD: None,
        FW_DEFAULT_FORWARD_POLICY: None,
    }
    errors = []
    commands = (
        (FW_UFW_STATUS, ["ufw", "status", "verbose"]),
        (FW_PACKAGES, ["dpkg-query", "-W", r"-f=${Package}\t${db:Status-Status}\n"]),
        (FW_UFW_SERVICE, [
            "systemctl", "show", "--no-pager", "-p", "Id", "-p", "LoadState",
            "-p", "UnitFileState", "-p", "ActiveState", "ufw.service",
        ]),
        (FW_IP_FORWARD, ["sysctl", "-n", "net.ipv4.ip_forward"]),
        (FW_DEFAULT_FORWARD_POLICY, [
            "awk", "toupper($0) ~ /^[[:space:]]*DEFAULT_FORWARD_POLICY[[:space:]]*=/",
            "/etc/default/ufw",
        ]),
    )
    for command_id, args in commands:
        data[command_id] = _run(command_id, args, errors, timeout)

    if all(result is None or result.returncode != 0 for result in data.values()):
        status = "error"
    elif errors:
        status = "partial"
    else:
        status = "success"
    return {"status": status, "data": data, "error": errors}
