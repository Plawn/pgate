"""Validate the same resolved settings corpus as tests/config_schema.rs."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
schema = json.loads((ROOT / "docs/reference/pyle.schema.json").read_text())
cases = json.loads((ROOT / "tests/contracts/configuration.json").read_text())
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)
for number, (expected, settings) in enumerate(cases, 1):
    if validator.is_valid(settings) != expected:
        raise SystemExit(f"Unexpected JSON Schema result for configuration case {number}")
print(f"Verified {len(cases)} configuration cases")
