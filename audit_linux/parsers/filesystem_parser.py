import json
import re

from audit_linux.common.command_ids import (
    FS_CAT, FS_FIND_NOGROUP, FS_FIND_NOUSER, FS_FIND_PROFILE_SCRIPTS,
    FS_FIND_SSH_DEFAULT, FS_FIND_SSH_DIR_CONFIGS, FS_FIND_SSH_GLOB, FS_FIND_SUID_SGID,
    FS_FIND_WW_DIR, FS_FIND_WW_FILE, FS_INCLUDE_LINES, FS_MOUNT_OPTIONS,
    FS_SCAN_MOUNTS, FS_STAT,
)
from .extraction import Extraction, absent, consensus, output, result

MAIN = "/etc/ssh/sshd_config"
DROPINS = "/etc/ssh/sshd_config.d"
SUID_EXCLUDES = ("nfs", "proc", "smb", "vfat", "iso9660", "efivarfs", "selinuxfs")
GENERAL_EXCLUDES = SUID_EXCLUDES + ("cifs", "ncpfs")


def metadata(raw, path):
    key = f"{FS_STAT}:{path}"
    cmd = result(raw, key)
    if absent(cmd):
        return False, None
    text = output(raw, key)
    if text is None:
        return None, None
    fields = text.rstrip("\n").split(None, 3)
    if len(fields) != 4 or "\n" in text.rstrip("\n"):
        raise ValueError("Invalid stat row")
    mode, uid, gid, group = fields
    return True, {"mode": mode.zfill(4) if re.fullmatch(r"[0-7]{1,4}", mode) else mode,
                  "uid": uid, "gid": gid, "group": group}


def projections(values, prefix, records, fields):
    for field in fields:
        values[f"{prefix}[*].{field}"] = [r[field] for r in records]


def path_list(raw, key):
    text = output(raw, key)
    if text is None:
        return None
    if not text:
        return []
    items = text.split("\0")
    if items.pop() or any(not p.startswith("/") for p in items):
        raise ValueError("Invalid NUL list")
    return items


def mount_rows(raw, key):
    text = output(raw, key)
    if text is None:
        return None
    rows = json.loads(text)["filesystems"]
    if not isinstance(rows, list):
        raise ValueError("Invalid flat mount inventory")
    for row in rows:
        if not isinstance(row, dict) or row.get("children") or not isinstance(row.get("target"), str):
            raise ValueError("Invalid mount row")
        if not row["target"].startswith("/") or "\0" in row["target"]:
            raise ValueError("Invalid mount target")
    return rows


def scan_targets(rows, suid):
    targets = {}
    for row in rows:
        target, fstype, options = row["target"], row.get("fstype"), row.get("options")
        record = fstype, options
        if not all(isinstance(s, str) and s.strip() for s in record):
            return None
        if target in targets and targets[target] != record:
            return None
        targets[target] = record
    selected = []
    for t, (fstype, opts) in targets.items():
        if suid:
            if t.startswith("/run/user/") or fstype.startswith(SUID_EXCLUDES) or {"nosuid", "noexec"}.intersection(opts.split(",")):
                continue
        elif fstype.startswith(GENERAL_EXCLUDES) or any(t == p or t.startswith(p + "/") for p in ("/run", "/tmp", "/var/tmp")):
            continue
        selected.append(t)
    return selected


def paths_for(raw, source, targets):
    if targets is None:
        return None
    paths = []
    for target in targets:
        batch = path_list(raw, f"{source}:{target}")
        if batch is None:
            return None
        paths.extend(batch)
    return paths


def scan(raw, state):
    rows = None
    with state.group("scan_mounts") as (_, __):
        rows = mount_rows(raw, FS_SCAN_MOUNTS)
    if rows is None:
        return
    targets = scan_targets(rows, False)
    for source, key in ((FS_FIND_NOUSER, "filesystem.files_without_owner"),
                        (FS_FIND_NOGROUP, "filesystem.files_without_group"),
                        (FS_FIND_WW_FILE, "filesystem.world_writable.regular_files")):
        with state.group(source) as (v, _):
            v[key] = paths_for(raw, source, targets)
    with state.group("world_writable.directories") as (v, _):
        paths = paths_for(raw, FS_FIND_WW_DIR, targets)
        if paths is not None:
            records = [metadata(raw, p)[1] for p in paths]
            if all(r is not None for r in records):
                projections(v, "filesystem.world_writable.directories", records, ["mode"])
    with state.group("suid_sgid") as (v, _):
        paths = paths_for(raw, FS_FIND_SUID_SGID, scan_targets(rows, True))
        if paths == []:
            v["filesystem.suid_sgid.review_items[*].decision"] = []
        elif paths is not None:
            # No stable identity or integrity evidence for binding a human decision.
            v["filesystem.suid_sgid.review_items[*].decision"] = [None for p in paths]


def ssh_inventory(raw, state):
    with state.group("ssh_config.exists") as (v, _):
        exists, _meta = metadata(raw, MAIN)
        if exists is not None:
            v["filesystem.ssh_config.main_exists"] = exists
    with state.group("ssh_config.inventory") as (v, _):
        data = raw["data"]
        relevant = (FS_FIND_SSH_DEFAULT, FS_FIND_SSH_DIR_CONFIGS, FS_FIND_SSH_GLOB, FS_INCLUDE_LINES)
        if any(e.startswith(relevant) for e in raw["error"]):
            return
        if path_list(raw, FS_FIND_SSH_DEFAULT) is None:
            return
        files = [k.split(":", 1)[1] for k in data if k.startswith(FS_INCLUDE_LINES + ":")]
        if MAIN not in files or any(output(raw, FS_INCLUDE_LINES + ":" + p) is None for p in files):
            return
        dirs = [DROPINS]
        for key in data:
            if key.startswith(FS_FIND_SSH_GLOB + ":"):
                directory, pattern, filters = json.loads(key.split(":", 1)[1])
                if path_list(raw, key) is None:
                    return
                if "-xtype" not in filters and directory not in dirs:
                    dirs.append(directory)
        for prefix, paths in (("files", files), ("include_directories", dirs)):
            records = [metadata(raw, p) for p in paths]
            if all(exists is not None for exists, item in records):
                projections(v, "filesystem.ssh_config." + prefix, [r for exists, r in records if exists], ["mode", "uid", "gid"])


def literal_mask(value, shell):
    if re.fullmatch(r"[0-7]{1,4}", value):
        return value.zfill(4)
    if not shell:
        return None
    # A full symbolic assignment determines all nine permission bits. Relative
    # changes (+/-) depend on the previous mask and require shell control flow.
    masks = {}
    for clause in value.split(","):
        part = re.fullmatch(r"([ugo])=([rwx]*)", clause)
        if not part or part[1] in masks:
            return None
        allowed = sum(bit for char, bit in (("r", 4), ("w", 2), ("x", 1)) if char in part[2])
        masks[part[1]] = str(7 - allowed)
    return "0" + "".join(masks[c] for c in "ugo") if set(masks) == set("ugo") else None


def umask(raw, state):
    # Scope is /etc/profile, discovered profile.d scripts and /etc/login.defs.
    # Only literal unconditional statements are understood. Never evaluate shell.
    with state.group("default_umask") as (v, _):
        scripts = path_list(raw, FS_FIND_PROFILE_SCRIPTS)
        if scripts is None:
            return
        masks = []
        for path in dict.fromkeys(["/etc/profile", "/etc/login.defs", *scripts]):
            text = output(raw, f"{FS_CAT}:{path}")
            if text is None:
                return
            for line in text.splitlines():
                code = line.partition("#")[0].strip()
                if not code:
                    continue
                if path == "/etc/login.defs":
                    if code.split()[0] != "UMASK":
                        continue
                elif code.split()[0] != "umask":
                    return
                parts = code.split()
                mask = literal_mask(parts[1], path != "/etc/login.defs") if len(parts) == 2 else None
                if mask is None:
                    return
                masks.append(mask)
        v["filesystem.default_umask.configured"] = bool(masks)
        v["filesystem.default_umask.assignments[*].mask"] = masks


def parse(raw, errors):
    state = Extraction("filesystem", raw, errors)
    for name in ("passwd", "group", "shadow", "gshadow", "shells"):
        with state.group("stat." + name) as (v, _):
            exists, record = metadata(raw, "/etc/" + name)
            if exists is not None:
                prefix = "filesystem.files." + name
                v[prefix + ".exists"] = exists
                owner = "group" if name in {"shadow", "gshadow"} else "gid"
                projections(v, prefix + ".existing", [record] if exists else [], ["mode", "uid", owner])
    with state.group("password_history") as (v, _):
        entries = [metadata(raw, p) for p in ("/etc/security/opasswd", "/etc/security/opasswd.old")]
        if all(exists is not None for exists, rec in entries):
            projections(v, "filesystem.password_history.existing_files",
                        [rec for exists, rec in entries if exists], ["mode", "uid", "gid"])
    scan(raw, state)
    with state.group("tmp_mount") as (v, _):
        rows = mount_rows(raw, FS_MOUNT_OPTIONS)
        if rows is not None:
            direct = [r for r in rows if r["target"] == "/tmp"]
            parent = [r for r in rows if r["target"] == "/"]
            if direct or parent:
                v["filesystem.tmp_mount.separate"] = bool(direct)
                opts = consensus([r.get("options") for r in direct or parent])
                if isinstance(opts, str) and opts.strip() and all(opts.split(",")):
                    v["filesystem.tmp_mount.options"] = opts.split(",")
    ssh_inventory(raw, state)
    umask(raw, state)
    return state.finish()
