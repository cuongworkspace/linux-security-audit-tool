import ipaddress
import re

from audit_linux.common.command_ids import SVC_EXIM, SVC_EXIM4, SVC_PACKAGES, SVC_POSTFIX, SVC_SENDMAIL, SVC_SS_IPV4, SVC_SS_IPV6
from .extraction import Extraction, output, packages, review, unit_states

UNITS = {"apache2": ("apache2.socket", "apache2.service"), "nginx": ("nginx.service",),
         "vsftpd": ("vsftpd.service",), "samba": ("smbd.service",),
         "telnet": ("inetutils-inetd.service",), "tftpd_hpa": ("tftpd-hpa.service",)}


def listeners(text, family):
    entries = []
    for line in text.splitlines():
        fields = line.split(None, 6)
        if len(fields) < 6 or fields[0] not in {"tcp", "udp"}:
            raise ValueError("Malformed listener record")
        host, sep, port = fields[4].rpartition(":")
        if not sep or not port.isascii() or not port.isdecimal():
            raise ValueError("Malformed local endpoint")
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        addr, _, interface = host.partition("%")
        if addr == "*":
            addr = "0.0.0.0" if family == 4 else "::"
        if ipaddress.ip_address(addr).version != family:
            raise ValueError("Unexpected address family")
        entries.append({"protocol": fields[0], "address": addr, "interface": interface,
                        "port": port, "process": fields[6] if len(fields) == 7 else None})
    return entries


def ip_literals(tokens):
    if not tokens:
        return None
    for item in tokens:
        try:
            ipaddress.ip_address(item)
        except ValueError:
            return None
    return tokens


def bind_addresses(raw, installed):
    # Symbolic/default bindings need additional effective configuration. Distinct
    # MTA outputs form one inventory; one missing binding invalidates the aggregate.
    groups = []
    if "postfix" in installed:
        text = output(raw, SVC_POSTFIX)
        groups.append(ip_literals(re.split(r"[,\s]+", text.strip())) if text else None)
    if installed.intersection({"exim4-daemon-light", "exim4-daemon-heavy"}):
        sources = [output(raw, k) for k in (SVC_EXIM4, SVC_EXIM) if raw["data"].get(k) is not None]
        if len(sources) != 1 or not sources[0]:
            return None
        match = re.fullmatch(r"local_interfaces\s*=\s*(.+)", sources[0].strip())
        # Accept an unambiguous single literal or Exim's explicit separator.
        items = []
        if match:
            value = match[1].strip()
            items = ([s.strip() for s in value[2:].split(value[1])]
                     if len(value) >= 3 and value[0] == "<" else [value])
        groups.append(ip_literals(items))
    if "sendmail-bin" in installed:
        text = output(raw, SVC_SENDMAIL)
        items = []
        for line in (text or "").splitlines():
            value = line.partition("#")[0].partition("=")[2]
            addresses = [part.partition("=")[2].strip() for part in value.split(",")
                         if part.partition("=")[0].strip().lower() == "addr"]
            if len(addresses) != 1:
                return None
            items.extend(addresses)
        groups.append(ip_literals(items))
    if any(group is None for group in groups):
        return None
    return [item for group in groups for item in group]


def parse(raw, errors):
    state = Extraction("services", raw, errors)
    inventory = None
    with state.group("packages") as (v, _):
        text = output(raw, SVC_PACKAGES)
        if text is not None:
            rows = packages(text)
            installed = [pkg for pkg, status in rows if status == "installed"]
            # dpkg can return repeated package names. Incompatible states have
            # no established precedence, so suppress only the affected scope.
            flags = {}
            for name, status in rows:
                flags.setdefault(name, set()).add(status == "installed")
            conflicting = {name for name, outcomes in flags.items() if len(outcomes) > 1}
            for svc in UNITS:
                pkg = "tftpd-hpa" if svc == "tftpd_hpa" else svc
                def matches(name):
                    return name.startswith("telnetd") if svc == "telnet" else name == pkg
                v[f"services.{svc}.installed_packages"] = (
                    None if any(matches(x) for x in conflicting) else [x for x in installed if matches(x)])
            if not conflicting.intersection({"postfix", "exim4-daemon-light", "exim4-daemon-heavy", "sendmail-bin"}):
                inventory = set(installed)
    for svc, expected in UNITS.items():
        with state.group(svc) as (v, _):
            text = output(raw, svc)
            if text is not None:
                enabled, active = unit_states(text, expected)
                v[f"services.{svc}.units[*].enabled_state"] = enabled
                v[f"services.{svc}.units[*].active_state"] = active
    with state.group("smtp.listeners") as (v, requests):
        v4, v6 = output(raw, SVC_SS_IPV4), output(raw, SVC_SS_IPV6)
        if v4 is not None and v6 is not None:
            entries = listeners(v4, 4) + listeners(v6, 6)
            v["services.mta.smtp_listener_addresses[*]"] = [e["address"] for e in entries if e["port"] in {"25", "465", "587"}]
            if all(e["process"] for e in entries):
                key = "services.listening_endpoint_reviews[*].decision"
                if entries:
                    v[key] = [None] * len(entries)
                    review(v, requests, key, "services.tmp.endpoints", entries)
                else:
                    v[key] = []
    with state.group("mta.bindings") as (v, _):
        if inventory is not None:
            v["services.mta.config_bind_addresses[*]"] = bind_addresses(raw, inventory)
    return state.finish()
