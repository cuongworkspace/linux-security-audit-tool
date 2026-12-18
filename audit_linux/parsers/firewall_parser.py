import re

from audit_linux.common.command_ids import FW_DEFAULT_FORWARD_POLICY, FW_IP_FORWARD, FW_PACKAGES, FW_UFW_SERVICE, FW_UFW_STATUS
from .extraction import Extraction, consensus, decode, output, packages, result, unit_states


def parse(raw, errors):
    state = Extraction("firewall", raw, errors)
    with state.group("ufw_status") as (v, _):
        text = output(raw, FW_UFW_STATUS)
        if text is not None:
            status = re.findall(r"^Status:[ \t]*(\S+)[ \t]*$", text, re.M)
            v["firewall.ufw.status"] = consensus(status)
            defaults = re.findall(r"^Default:[ \t]*(.*)$", text, re.M)
            for direction in ("incoming", "outgoing", "routed"):
                observed = []
                for line in defaults:
                    for entry in line.split(","):
                        match = re.fullmatch(r"\s*(\S+)\s+\(" + direction + r"\)\s*", entry)
                        if match:
                            observed.append(match[1])
                v[f"firewall.ufw.default_{direction}_policy"] = consensus(observed)
    with state.group("packages") as (v, _):
        text = output(raw, FW_PACKAGES)
        if text is not None:
            rows = packages(text)
            states = [s == "installed" for name, s in rows if name == "ufw"]
            v["firewall.ufw.package_installed"] = consensus(states) if states else False
        else:
            cmd = result(raw, FW_PACKAGES)
            if cmd is not None and cmd.returncode == 1:
                # Only a complete positive record independently attests installation.
                rows = decode(cmd.stdout).split("\n")[:-1]
                observations = [line for line in rows if line.startswith("ufw\t")]
                if observations and all(line == "ufw\tinstalled" for line in observations):
                    v["firewall.ufw.package_installed"] = True
    with state.group("ufw_service") as (v, _):
        text = output(raw, FW_UFW_SERVICE)
        if text is not None:
            enabled, active = unit_states(text, ("ufw.service",))
            v["firewall.ufw.unit_enabled_state"] = enabled[0] if enabled else None
            v["firewall.ufw.unit_active_state"] = active[0] if active else None
    with state.group("ip_forward") as (v, _):
        text = output(raw, FW_IP_FORWARD)
        if text is not None:
            v["firewall.ipv4_forwarding_enabled"] = {"0": False, "1": True}.get(text.strip())
    with state.group("default_forward_policy") as (v, _):
        text = output(raw, FW_DEFAULT_FORWARD_POLICY)
        if text is not None:
            vals = []
            for line in text.splitlines():
                match = re.fullmatch(r"""\s*DEFAULT_FORWARD_POLICY\s*=\s*(["']?)([A-Za-z]+)\1\s*(?:#.*)?""", line)
                vals.append({"ACCEPT": "allow", "DROP": "deny", "REJECT": "reject"}.get(match[2]) if match else None)
            v["firewall.ufw.persistent_routed_default"] = consensus(vals)
    return state.finish()
