"""Run the local collectors and verify the final report pair in a temporary directory."""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(folder, code):
    paths = list((folder / "reports").iterdir())
    require(len(paths) == 2, "Expected exactly two report files")
    doc = next(p for p in paths if p.suffix == ".json")
    html = doc.with_suffix(".html")
    require(html in paths, "Mismatched file names")
    require(all((p.stat().st_mode & 0o777) == 0o400 for p in paths), "Unexpected report permissions")
    report = json.loads(doc.read_text("utf-8"))
    schema = json.loads((ROOT / "registry/schemas/report.schema.json").read_text("utf-8"))
    jsonschema.validate(report, schema)
    embedded = re.search(r'<script type="application/json" id="payload">(.*?)</script>', html.read_text("utf-8"))
    require(embedded and json.loads(embedded[1]) == report, "HTML data differs from JSON")
    total, success = 0, 0
    rules = list((ROOT / "registry/rules").glob("*.yaml"))
    require({p.stem for p in rules} == set(report["results"]), "Unexpected module selection")
    for path in rules:
        expected = yaml.safe_load(path.read_text("utf-8"))
        actual = report["results"][path.stem]
        require([(r["id"], r["reference"]) for r in actual] == [(r["id"], r["reference"]) for r in expected],
                "Rule list or reference mismatch")
        total += len(actual)
        success += sum(r["status"] == "SUCCESS" for r in actual)
    summary = report["summary"]
    require((total, success, total - success) == (summary["total"], summary["success"], summary["fail"]),
            "Rule totals differ")
    require(sum(len(a) for a in report["errors"].values()) == summary["error_count"], "Error count mismatch")
    require({"success":0, "partial":2, "error":1}[summary["pipeline_status"]] == code, "Exit status mismatch")
    require(report["metadata"]["batch"] and not report["metadata"]["manual_review"], "Unexpected review mode")
    print("Paired reports verified on", report["metadata"]["os_name"], "·", total, "rules")
    print("Pipeline:", summary["pipeline_status"], "· Errors:", summary["error_count"])
    for name, info in summary["modules"].items():
        print(name, info["pipeline_status"], info["success"], "of", info["total"], "rules passed")
    return code


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="audit-check-") as tmp:
        run = subprocess.run([sys.executable, "-B", str(ROOT / "main.py"), "-b"], cwd=tmp, capture_output=True)
        if run.returncode not in (0,1,2):
            sys.stderr.buffer.write(run.stderr)
            sys.exit(3)
        try:
            sys.exit(verify(Path(tmp), run.returncode))
        except Exception as exc:
            print("Report verification failed:", type(exc).__name__, file=sys.stderr)
            sys.exit(3)
