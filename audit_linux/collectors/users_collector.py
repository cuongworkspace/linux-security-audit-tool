"""Collect raw local group, user and password-aging evidence on Linux."""

import os
import subprocess

from audit_linux.common.command_ids import (
    USERS_GROUP,
    USERS_PASSWD,
    USERS_LOGIN_DEFS,
    USERS_SHADOW,
    USERS_USERADD,
)


def _run(command_id, args, errors, timeout):
    """Keep completed commands intact and report failures by source ID."""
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


def collect_users(*, timeout=30):
    """Run the five independent sources in order and return status, data and errors."""
    data = {
        USERS_GROUP: None,
        USERS_PASSWD: None,
        USERS_LOGIN_DEFS: None,
        USERS_SHADOW: None,
        USERS_USERADD: None,
    }
    errors = []
    name_and_id = '{print $1 ":" $3}'
    commands = (
        (USERS_GROUP, ["awk", "-F:", name_and_id, "/etc/group"]),
        (USERS_PASSWD, ["awk", "-F:", name_and_id, "/etc/passwd"]),
        (USERS_LOGIN_DEFS, [
            "awk", "$1 ~ /^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE)$/ {print $0}",
            "/etc/login.defs",
        ]),
        (USERS_SHADOW, [
            "awk", "-F:", r'$2 ~ /^\$.+\$/ {print $1 ":" $4 ":" $5 ":" $6 ":" $7}',
            "/etc/shadow",
        ]),
        (USERS_USERADD, ["useradd", "-D"]),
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
