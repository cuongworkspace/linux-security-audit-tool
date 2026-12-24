"""Join guidance to the selected modules by source ID."""
import json

from ..rule_engine import registry


def load_catalog(rules, sources):
    labels = json.loads((registry.ROOT.parent / "parameters/report_labels.json").read_text("utf-8"))
    catalog = {}
    for module, group in rules.items():
        guidance = registry._read(registry.ROOT / "recommendations" / (module + ".yaml"))
        if set(guidance) != {rule["reference"] for rule in group}:
            raise ValueError("Recommendation coverage differs from the module")
        for rule in group:
            ref = rule["reference"]
            item = guidance[ref]
            source = sources[ref]
            if (ref in catalog or source["title"] != rule["title"] or set(item) != {"recommendation"}
                    or not isinstance(item["recommendation"], str) or not item["recommendation"].strip()):
                raise ValueError("Inconsistent source or recommendation")
            label = labels.get(ref, {})
            catalog[ref] = {
                "name": label.get("label", rule["title"]),
                "title": rule["title"],
                "recommendation": item["recommendation"],
                "source": {"document": source["document"], "version": source["version"],
                           "section": source["recommendation"], "page": label.get("remediation_page")},
            }
    return catalog
