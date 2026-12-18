"""Static, bundled registry. Definition checks belong to the development tests."""
from pathlib import Path

import yaml

from ..common.evidence_keys import KEYS

ROOT = Path(__file__).resolve().parents[2] / "registry"


def _read(path):
    with path.open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def load_rules(selection):
    """Use the registered module name, never the rule's ID prefix or a user path."""
    selected = tuple(selection)
    if len(set(selected)) != len(selected) or not set(selected) <= KEYS.keys():
        raise ValueError("Unknown or repeated module")
    return {module: _read(ROOT / "rules" / (module + ".yaml")) for module in selected}


def load_sources():
    return _read(ROOT / "sources.yaml")
