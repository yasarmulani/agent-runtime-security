"""Redaction applied to audit payloads before they are hashed and stored.

Redaction runs *before* hashing, so a secret never enters the log or the
hash chain. The chain proves the integrity of what was logged, not of what
was redacted away (see ADR-006).

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any, Protocol

REDACTED = "[REDACTED]"

DEFAULT_SENSITIVE_KEYS: tuple[str, ...] = (
    r"pass(word|wd)?",
    r"secret",
    r"token",
    r"api[_-]?key",
    r"authori[sz]ation",
    r"credential",
    r"private[_-]?key",
    r"cookie",
    r"session[_-]?key",
)


class Redactor(Protocol):
    """Transforms a JSON payload into a version safe to persist."""

    def redact(self, payload: dict[str, Any]) -> dict[str, Any]: ...


class NoRedaction:
    """Identity redactor. Only for tests that need raw payloads."""

    def redact(self, payload: dict[str, Any]) -> dict[str, Any]:
        return payload


class KeyRedactor:
    """Replaces the value of any key whose name matches a sensitive pattern.

    Matching is case-insensitive and applies at every nesting depth. This is
    a defence-in-depth measure, not a guarantee: a secret stored under an
    innocuous key name is not caught. The primary control is that the
    gateway records content hashes, not raw tool output (ADR-006).
    """

    def __init__(self, patterns: Iterable[str] = DEFAULT_SENSITIVE_KEYS) -> None:
        joined = "|".join(f"(?:{p})" for p in patterns)
        self._pattern = re.compile(joined, re.IGNORECASE) if joined else None

    def redact(self, payload: dict[str, Any]) -> dict[str, Any]:
        result = self._walk(payload)
        assert isinstance(result, dict)
        return result

    def _walk(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                key: REDACTED if self._is_sensitive(key) else self._walk(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [self._walk(item) for item in value]
        return value

    def _is_sensitive(self, key: object) -> bool:
        return (
            self._pattern is not None
            and isinstance(key, str)
            and self._pattern.search(key) is not None
        )
