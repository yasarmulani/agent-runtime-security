"""Canonical JSON encoding and hashing.

Every hash in ARS (audit chain links today; approval bindings and replay
fingerprints later) is computed over the same canonical encoding, so two
semantically identical objects always hash identically.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from pydantic import BaseModel


def _normalise(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    return value


def canonical_json(value: Any) -> bytes:
    """Encode ``value`` as canonical UTF-8 JSON.

    Rules: keys sorted, no insignificant whitespace, NaN/Infinity rejected,
    non-ASCII kept as UTF-8. Pydantic models are dumped in JSON mode first.

    Raises:
        ValueError: if the value contains NaN or Infinity.
        TypeError: if the value is not JSON-serialisable.
    """
    return json.dumps(
        _normalise(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=_normalise_default,
    ).encode("utf-8")


def _normalise_default(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    raise TypeError(f"Object of type {type(value).__name__} is not canonically serialisable")


def sha256_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()
