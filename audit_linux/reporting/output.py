"""Write paired, owner-readable reports without replacing previous runs."""
import base64
import hashlib
import json
import os
import re
import secrets
from pathlib import Path

ASSETS = Path(__file__).with_name("assets")


def render_html(report):
    template = (ASSETS / "results.html").read_text(encoding="utf-8")
    style = (ASSETS / "results.css").read_text(encoding="utf-8")
    script = (ASSETS / "results.js").read_text(encoding="utf-8")
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    data = json.dumps(report, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    # A closing script tag must never be parsed from report data.
    data = data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return (template.replace("{{CSS}}", style).replace("{{SCRIPT_HASH}}", digest)
            .replace("{{SCRIPT}}", script).replace("{{REPORT}}", data))


def _safe_component(value):
    return re.sub("[^A-Za-z0-9.-]+", "-", value).strip(".-")[:48] or "unknown"


def _base_name(metadata):
    name = _safe_component(metadata["os"])
    version = _safe_component(metadata["os_version"])
    when = metadata["finished_at"].replace("-", "").replace(":", "").replace(".", "")
    return f"audit_results_{name}_{version}_{when}"


def write_reports(report, directory=Path("reports")):
    directory = Path(directory).absolute()
    base = _base_name(report["metadata"])
    contents = {"json": json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + "\n",
                "html": render_html(report)}
    directory.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    staged, published = {}, {}
    try:
        for ext, text in contents.items():
            name = ".audit-" + secrets.token_hex(16)
            handle = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=fd)
            staged[ext] = name
            with os.fdopen(handle, "wb") as stream:
                stream.write(text.encode("utf-8"))
                stream.flush()
                os.fchmod(stream.fileno(), 0o400)
                os.fsync(stream.fileno())
        # Both files must be complete before either final name is visible.
        for attempt in range(4):
            stem = base if not attempt else base + "_" + secrets.token_hex(4)
            try:
                for ext, temp in staged.items():
                    name = f"{stem}.{ext}"
                    os.link(temp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                    published[ext] = name
                return {ext: directory / name for ext, name in published.items()}
            except BaseException as exc:
                for name in published.values():
                    os.unlink(name, dir_fd=fd)
                published.clear()
                if not isinstance(exc, FileExistsError) or attempt == 3:
                    raise
    finally:
        try:
            for name in staged.values():
                os.unlink(name, dir_fd=fd)
        finally:
            os.close(fd)
