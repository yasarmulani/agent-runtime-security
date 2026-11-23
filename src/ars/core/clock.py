"""Injectable time and identifier sources.

Nothing in the gateway reads the wall clock or generates random identifiers
directly. Both are injected so that a recorded session can be replayed with
identical timestamps and identifiers (see ADR-007).

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import itertools
import threading
import time
import uuid
from typing import Protocol


class Clock(Protocol):
    """Source of time in integer nanoseconds."""

    def now_ns(self) -> int: ...


class SystemClock:
    """Wall-clock time. Use in production; never in replay or tests."""

    def now_ns(self) -> int:
        return time.time_ns()


class ManualClock:
    """Deterministic clock that advances by a fixed step on every read."""

    def __init__(self, start_ns: int = 0, step_ns: int = 1_000) -> None:
        if step_ns < 0:
            raise ValueError("step_ns must be non-negative")
        self._now = start_ns
        self._step = step_ns
        self._lock = threading.Lock()

    def now_ns(self) -> int:
        with self._lock:
            current = self._now
            self._now += self._step
            return current

    def advance(self, delta_ns: int) -> None:
        if delta_ns < 0:
            raise ValueError("time cannot move backwards")
        with self._lock:
            self._now += delta_ns


class IdSource(Protocol):
    """Source of unique identifiers."""

    def next_id(self, prefix: str) -> str: ...


class UuidIds:
    """Random UUID4 identifiers. Use in production."""

    def next_id(self, prefix: str) -> str:
        return f"{prefix}_{uuid.uuid4().hex}"


class SequentialIds:
    """Deterministic identifiers: ``<prefix>_000001``, ``<prefix>_000002``, ..."""

    def __init__(self) -> None:
        self._counter = itertools.count(1)
        self._lock = threading.Lock()

    def next_id(self, prefix: str) -> str:
        with self._lock:
            return f"{prefix}_{next(self._counter):06d}"
