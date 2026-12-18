from audit_linux.common.command_ids import USERS_GROUP, USERS_LOGIN_DEFS, USERS_PASSWD, USERS_SHADOW, USERS_USERADD
from .extraction import Extraction, output, review

POLICIES = ("min_days", "max_days", "warn_days", "inactive_days")
DIRECTIVES = {"PASS_MIN_DAYS": "min_days", "PASS_MAX_DAYS": "max_days", "PASS_WARN_AGE": "warn_days"}


def records(text, count):
    rows = []
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) != count or not fields[0] or fields[0].startswith("$"):
            raise ValueError("Malformed projected record")
        # Serialized password hashes never belong in these projected columns.
        if any("$" in v for v in fields[1:]):
            raise ValueError("Unexpected confidential column")
        rows.append(fields)
    return rows


def defaults(values, name, observations):
    prefix = f"users.defaults.{name}."
    values[prefix + "configured"] = bool(observations)
    # Snapshot Parameters explicitly preserves every in-scope declaration.
    values[prefix + "values[*]"] = observations


def parse(raw, errors):
    state = Extraction("users", raw, errors)
    for key, field in ((USERS_GROUP, "users.groups[*].gid"), (USERS_PASSWD, "users.users[*].uid")):
        with state.group(key) as (values, _):
            text = output(raw, key)
            if text is not None:
                values[field] = [row[1] for row in records(text, 2)]
    with state.group("login_defs") as (values, _):
        text = output(raw, USERS_LOGIN_DEFS)
        if text is not None:
            found = {name: [] for name in DIRECTIVES.values()}
            for line in text.splitlines():
                parts = line.partition("#")[0].split()
                if parts and parts[0] in DIRECTIVES:
                    if len(parts) != 2:
                        raise ValueError("Incomplete declaration")
                    found[DIRECTIVES[parts[0]]].append(parts[1])
            for name, entries in found.items():
                defaults(values, name, entries)
    with state.group("useradd") as (values, _):
        text = output(raw, USERS_USERADD)
        if text is not None:
            entries = [line.partition("=")[2] for line in text.splitlines() if line.startswith("INACTIVE=")]
            defaults(values, "inactive_days", entries)
    accounts = None
    with state.group("shadow") as (values, _):
        text = output(raw, USERS_SHADOW)
        if text is not None:
            accounts = records(text, 5)
            for index, name in enumerate(POLICIES, 1):
                column = [row[index] for row in accounts]
                values[f"users.password_enabled_local_accounts[*].{name}"] = [v or None for v in column]
    if accounts is not None:
        for index, name in enumerate(POLICIES, 1):
            with state.group("review." + name) as (values, reviews):
                observed = state.data[f"users.defaults.{name}.values[*]"]
                col = state.data[f"users.password_enabled_local_accounts[*].{name}"]
                if observed is not None and all(v is not None for v in col):
                    review(values, reviews, f"users.password_policy.{name}.review_decision",
                           f"users.tmp.{name}", {"defaults": observed, "accounts": [
                               [row[0], value] for row, value in zip(accounts, col)
                           ]})
    return state.finish()
