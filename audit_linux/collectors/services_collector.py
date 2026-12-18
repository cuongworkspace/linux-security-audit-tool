"""Collect raw Debian/Ubuntu service, listener and MTA configuration evidence."""

import os
import re
import shutil
import subprocess

from audit_linux.common.command_ids import (
    SVC_PACKAGES, SVC_APACHE2, SVC_NGINX, SVC_VSFTPD, SVC_SAMBA, SVC_TELNET,
    SVC_TFTP, SVC_SS_IPV4, SVC_SS_IPV6, SVC_POSTFIX, SVC_EXIM4, SVC_EXIM,
    SVC_SENDMAIL,
)

_DPKG_STATES = {
    b"not-installed", b"config-files", b"half-installed", b"unpacked",
    b"half-configured", b"triggers-awaited", b"triggers-pending", b"installed",
}
_MTA_PACKAGES = {b"postfix", b"exim4-daemon-light", b"exim4-daemon-heavy", b"sendmail-bin"}


def _run(command_id, args, errors, timeout):
    """Keep the raw subprocess result and record each execution failure once."""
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


def _collect_mta(data, errors, timeout):
    """Validate the entire inventory before running any detected MTA's command."""
    inventory = data[SVC_PACKAGES]
    if inventory is None or inventory.returncode != 0:
        return

    installed = set()
    for number, row in enumerate(inventory.stdout.splitlines(), 1):
        package, _, state = row.partition(b"\t")
        if not re.fullmatch(rb"[a-z0-9][a-z0-9.+-]*", package) or state not in _DPKG_STATES:
            errors.append(f"{SVC_PACKAGES}: invalid dpkg inventory row {number}")
            return
        if state == b"installed" and package in _MTA_PACKAGES:
            installed.add(package)

    if b"postfix" in installed:
        data[SVC_POSTFIX] = _run(SVC_POSTFIX, ["postconf", "-h", "inet_interfaces"], errors, timeout)
    if installed.intersection((b"exim4-daemon-light", b"exim4-daemon-heavy")):
        executable = shutil.which(SVC_EXIM4) or shutil.which(SVC_EXIM)
        if executable is None:
            errors.append(f"{SVC_EXIM}: installed daemon has no exim4 or exim executable")
        else:
            key = SVC_EXIM4 if os.path.basename(executable) == SVC_EXIM4 else SVC_EXIM
            data[key] = _run(key, [executable, "-bP", "local_interfaces"], errors, timeout)
    if b"sendmail-bin" in installed:
        args = ["awk", "toupper($0) ~ /^[[:space:]]*O[[:space:]]+DAEMONPORTOPTIONS[[:space:]]*=/",
                "/etc/mail/sendmail.cf"]
        data[SVC_SENDMAIL] = _run(SVC_SENDMAIL, args, errors, timeout)


def collect_services(*, timeout=30):
    """Run nine independent sources, then applicable MTA commands, and return raw evidence."""
    data = dict.fromkeys((
        SVC_PACKAGES, SVC_APACHE2, SVC_NGINX, SVC_VSFTPD, SVC_SAMBA, SVC_TELNET,
        SVC_TFTP, SVC_SS_IPV4, SVC_SS_IPV6, SVC_POSTFIX, SVC_EXIM4, SVC_EXIM, SVC_SENDMAIL,
    ))
    errors = []
    package_query = ["dpkg-query", "-W", r"-f=${Package}\t${db:Status-Status}\n"]
    data[SVC_PACKAGES] = _run(SVC_PACKAGES, package_query, errors, timeout)

    show = ["systemctl", "show", "--no-pager", "-p", "Id", "-p", "LoadState",
            "-p", "UnitFileState", "-p", "ActiveState"]
    units = (
        (SVC_APACHE2, ["apache2.socket", "apache2.service"]),
        (SVC_NGINX, ["nginx.service"]),
        (SVC_VSFTPD, ["vsftpd.service"]),
        (SVC_SAMBA, ["smbd.service"]),
        (SVC_TELNET, ["inetutils-inetd.service"]),
        (SVC_TFTP, ["tftpd-hpa.service"]),
    )
    for key, names in units:
        data[key] = _run(key, show + names, errors, timeout)
    data[SVC_SS_IPV4] = _run(SVC_SS_IPV4, ["ss", "-4", "-H", "-lntup"], errors, timeout)
    data[SVC_SS_IPV6] = _run(SVC_SS_IPV6, ["ss", "-6", "-H", "-lntup"], errors, timeout)

    _collect_mta(data, errors, timeout)
    if all(result is None or result.returncode != 0 for result in data.values()):
        status = "error"
    elif errors:
        status = "partial"
    else:
        status = "success"
    return {"status": status, "data": data, "error": errors}
