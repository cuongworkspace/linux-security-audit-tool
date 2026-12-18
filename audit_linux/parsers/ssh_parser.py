import re

from audit_linux.common.command_ids import SSH_BANNER_CONTENT, SSH_BANNER_STAT, SSH_CONFIG
from .extraction import Extraction, absent, consensus, output, result, review
from audit_linux.common.evidence_keys import KEYS


def parse(raw, errors):
    state = Extraction("ssh", raw, errors)
    with state.group("sshd") as (values, reviews):
        text = output(raw, SSH_CONFIG)
        if text is not None:
            scalar = {key[4:]: [] for key in KEYS["ssh"] if key.count(".") == 1}
            access = []
            for line in text.splitlines():
                parts = line.split(None, 1)
                if len(parts) != 2:
                    continue
                key, value = parts[0].lower(), parts[1]
                if key in scalar:
                    scalar[key].append(value)
                elif key in {"allowusers", "denyusers", "allowgroups", "denygroups"}:
                    access.append(line.strip())
            values.update({"ssh." + k: consensus(v) for k, v in scalar.items()})
            # Empty stdout supplies no observation of effective configuration.
            if text.strip():
                values["ssh.access_control.directives"] = access
                if access:
                    review(values, reviews, "ssh.access_control.review_decision",
                           "ssh.tmp.access_control", {"command": list(result(raw, SSH_CONFIG).args), "directives": access})
    banner = state.data["ssh.banner"]
    with state.group("banner.stat") as (values, _):
        if banner == "none":
            values.update({"ssh.banner_file.exists": False, "ssh.banner_file.review_decision": "rejected"})
        elif banner:
            stat = result(raw, SSH_BANNER_STAT)
            if stat is not None and stat.returncode == 0:
                values["ssh.banner_file.exists"] = True
            elif absent(stat):
                values.update({"ssh.banner_file.exists": False, "ssh.banner_file.review_decision": "rejected"})
    with state.group("banner.content") as (values, reviews):
        if state.data["ssh.banner_file.exists"] is True:
            kind = output(raw, SSH_BANNER_STAT)
            # Support the observed device/inode form and the Design 04 type-only form.
            if kind and re.fullmatch(r"(?:[0-9]+ [0-9]+ )?regular (?:empty )?file", kind.rstrip("\n")):
                content = output(raw, SSH_BANNER_CONTENT)
                if content is not None:
                    review(values, reviews, "ssh.banner_file.review_decision", "ssh.tmp.banner_content", content)
    return state.finish()
