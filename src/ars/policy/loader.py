"""Load and validate policy files.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from ars.policy.model import Policy


class PolicyLoadError(ValueError):
    """A policy file is not valid YAML or does not match the schema."""


def parse_policy(text: str) -> Policy:
    """Parse YAML text into a validated ``Policy``. Uses ``yaml.safe_load`` only."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyLoadError(f"invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyLoadError("policy must be a YAML mapping")
    try:
        return Policy.model_validate(data)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or '<root>'}: {e['msg']}" for e in exc.errors()
        )
        raise PolicyLoadError(f"policy schema error: {details}") from exc


def load_policy(path: str | Path) -> Policy:
    return parse_policy(Path(path).read_text(encoding="utf-8"))
