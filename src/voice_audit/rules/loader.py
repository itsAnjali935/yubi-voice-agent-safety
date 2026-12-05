"""Load and validate YAML or JSON ruleset configurations."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from voice_audit.models import RulesetConfig


def load_ruleset(path: str | Path) -> RulesetConfig:
    """Load and schema-validate a ruleset file (YAML or JSON)."""
    rule_path = Path(path)
    if not rule_path.exists():
        raise FileNotFoundError(f"Ruleset file not found: {rule_path}")

    raw_text = rule_path.read_text(encoding="utf-8")
    if rule_path.suffix.lower() == ".json":
        data = json.loads(raw_text)
    else:
        data = yaml.safe_load(raw_text)

    if not isinstance(data, dict):
        raise ValueError(f"Ruleset at {rule_path} must deserialize to a mapping")

    return RulesetConfig.model_validate(data)
