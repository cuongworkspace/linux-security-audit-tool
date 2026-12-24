"""Collect raw SSH configuration and banner evidence on GNU/Linux."""

import os
import stat
import subprocess

from audit_linux.common.command_ids import SSH_BANNER_CONTENT, SSH_BANNER_STAT, SSH_CONFIG

DEFAULT_SSHD = "/usr/sbin/sshd"


def _run(args, errors, timeout, *, stdin=None):
    """Keep completed commands intact and record execution failures."""
    try:
        result = subprocess.run(
            args, capture_output=True, check=False, timeout=timeout, stdin=stdin,
            env={**os.environ, "LC_ALL": "C", "LANGUAGE": "C"},
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        errors.append(f"{args[0]}: {exc}")
        return None
    if result.returncode != 0:
        errors.append(f"{args[0]}: exit {result.returncode}")
    return result


def collect_ssh(*, sshd=DEFAULT_SSHD, config=None, context=None, timeout=30):
    """Return status, raw command results keyed by source ID, and collection errors."""
    data = {SSH_CONFIG: None, SSH_BANNER_STAT: None, SSH_BANNER_CONTENT: None}
    errors = []
    args = [sshd, "-T"]
    if config is not None:
        args.extend(["-f", config])
    if context is not None:
        args.extend(["-C", context])

    res_sshd = _run(args, errors, timeout)
    data[SSH_CONFIG] = res_sshd
    if res_sshd is None or res_sshd.returncode != 0:
        return {"status": "error", "data": data, "error": errors}

    banner = None
    for line in res_sshd.stdout.split(b"\n"):
        fields = line.split(None, 1)
        if fields and fields[0].lower() == b"banner":
            if len(fields) == 2:
                banner = os.fsdecode(fields[1])
            break
    if banner is None or banner == "none":
        return {"status": "success", "data": data, "error": errors}

    # An incomplete banner collection still has usable sshd output.
    raw = {"status": "partial", "data": data, "error": errors}
    res_stat = _run(
        ["stat", "-L", "-c", "%d %i %F", "--", banner], errors, timeout,
    )
    data[SSH_BANNER_STAT] = res_stat
    if res_stat is None or res_stat.returncode != 0:
        return raw
    try:
        device, inode, file_type = res_stat.stdout.rstrip(b"\n").split(None, 2)
        identity = (int(device), int(inode))
    except ValueError:
        errors.append("stat: cannot read banner device, inode and file type")
        return raw
    if file_type not in (b"regular file", b"regular empty file"):
        errors.append("stat: banner is not a regular file")
        return raw

    try:
        fd = os.open(banner, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as exc:
        errors.append(f"open: {exc}")
        return raw

    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            errors.append("fstat: opened banner is not a regular file")
        elif (info.st_dev, info.st_ino) != identity:
            errors.append("fstat: banner device or inode differs from stat")
        else:
            data[SSH_BANNER_CONTENT] = _run(["cat"], errors, timeout, stdin=fd)
    except OSError as exc:
        errors.append(f"fstat: {exc}")
    finally:
        try:
            os.close(fd)
        except OSError as exc:
            errors.append(f"close: {exc}")

    raw["status"] = "partial" if errors else "success"
    return raw
