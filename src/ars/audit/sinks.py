"""Storage back ends for the audit log.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from ars.audit.log import AuditEvent


class AuditSink(Protocol):
    """Append-only event storage."""

    def append(self, event: AuditEvent) -> None:
        """Durably store ``event``. Must raise on failure, never drop silently."""
        ...

    def read_all(self) -> Iterator[AuditEvent]:
        """Yield every stored event in append order."""
        ...


class MemorySink:
    """In-process storage for tests and short demos."""

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []

    def append(self, event: AuditEvent) -> None:
        self._events.append(event)

    def read_all(self) -> Iterator[AuditEvent]:
        return iter(list(self._events))

    # Test-only escape hatch used to simulate tampering.
    def _replace(self, index: int, event: AuditEvent) -> None:
        self._events[index] = event


class JsonlFileSink:
    """One JSON object per line, opened in append mode.

    Each append is flushed and (optionally) fsync'd before returning, so an
    event the gateway believes is recorded has reached the OS (or the disk).
    """

    def __init__(self, path: str | Path, *, fsync: bool = True) -> None:
        self._path = Path(path)
        self._fsync = fsync
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.touch(exist_ok=True)

    @property
    def path(self) -> Path:
        return self._path

    def append(self, event: AuditEvent) -> None:
        line = event.model_dump_json() + "\n"
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            if self._fsync:
                os.fsync(handle.fileno())

    def read_all(self) -> Iterator[AuditEvent]:
        from ars.audit.log import AuditEvent

        with self._path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    yield AuditEvent.model_validate_json(line)
