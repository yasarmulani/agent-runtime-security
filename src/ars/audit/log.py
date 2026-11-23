"""Hash-chained audit log.

Every event stores the SHA-256 hash of the previous event. Changing,
removing, reordering or inserting any event breaks the chain at that point,
and :func:`verify_events` reports the first sequence number where it breaks.

What this does NOT protect against: an attacker with write access to the
whole log can rewrite it and recompute every hash. Defending against that
needs periodic checkpoints anchored outside the attacker's reach (signed or
published elsewhere). That is planned, not implemented (see ADR-006).

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import threading
from collections.abc import Iterable
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from ars.audit.redaction import KeyRedactor, Redactor
from ars.audit.sinks import AuditSink
from ars.core.canonical import canonical_json, sha256_hex
from ars.core.clock import Clock

GENESIS_HASH = "0" * 64


class AuditEventType(StrEnum):
    REQUEST_RECEIVED = "request_received"
    STAGE_RESULT = "stage_result"
    DECISION = "decision"
    EXECUTION_STARTED = "execution_started"
    EXECUTION_RESULT = "execution_result"
    EXECUTION_ERROR = "execution_error"
    POST_STAGE_RESULT = "post_stage_result"
    POST_STAGE_ERROR = "post_stage_error"


class AuditEvent(BaseModel):
    """One immutable, chained audit record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    seq: int = Field(ge=0)
    ts_ns: int = Field(ge=0)
    session_id: str
    call_id: str
    event_type: AuditEventType
    payload: dict[str, JsonValue]
    prev_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    hash: str = Field(pattern=r"^[0-9a-f]{64}$")


def compute_event_hash(
    *,
    seq: int,
    ts_ns: int,
    session_id: str,
    call_id: str,
    event_type: AuditEventType | str,
    payload: dict[str, Any],
    prev_hash: str,
) -> str:
    """Hash every field of an event except ``hash`` itself."""
    body = {
        "seq": seq,
        "ts_ns": ts_ns,
        "session_id": session_id,
        "call_id": call_id,
        "event_type": str(event_type),
        "payload": payload,
        "prev_hash": prev_hash,
    }
    return sha256_hex(canonical_json(body))


class VerificationReport(BaseModel):
    """Result of checking a chain of audit events."""

    model_config = ConfigDict(frozen=True)

    ok: bool
    events_checked: int
    first_bad_seq: int | None = None
    problem: str | None = None


def verify_events(events: Iterable[AuditEvent]) -> VerificationReport:
    """Check sequence continuity, back-links and self-hashes of every event."""
    expected_prev = GENESIS_HASH
    checked = 0
    for expected_seq, event in enumerate(events):
        checked = expected_seq + 1
        if event.seq != expected_seq:
            return VerificationReport(
                ok=False,
                events_checked=checked,
                first_bad_seq=expected_seq,
                problem=f"sequence gap: expected seq {expected_seq}, found {event.seq}",
            )
        if event.prev_hash != expected_prev:
            return VerificationReport(
                ok=False,
                events_checked=checked,
                first_bad_seq=event.seq,
                problem="prev_hash does not match the preceding event",
            )
        recomputed = compute_event_hash(
            seq=event.seq,
            ts_ns=event.ts_ns,
            session_id=event.session_id,
            call_id=event.call_id,
            event_type=event.event_type,
            payload=event.payload,
            prev_hash=event.prev_hash,
        )
        if recomputed != event.hash:
            return VerificationReport(
                ok=False,
                events_checked=checked,
                first_bad_seq=event.seq,
                problem="event content does not match its hash",
            )
        expected_prev = event.hash
    return VerificationReport(ok=True, events_checked=checked)


class AuditWriteError(RuntimeError):
    """Raised when an event cannot be recorded.

    The gateway lets this propagate. Because the decision is recorded before
    execution, a failed write prevents the tool from running (ADR-003).
    """


class AuditLog:
    """Append-only, hash-chained event recorder.

    Opening a log over a sink that already holds events verifies the existing
    chain and resumes from its tail. A broken chain refuses to open.
    """

    def __init__(
        self,
        sink: AuditSink,
        clock: Clock,
        redactor: Redactor | None = None,
    ) -> None:
        self._sink = sink
        self._clock = clock
        self._redactor: Redactor = redactor if redactor is not None else KeyRedactor()
        self._lock = threading.Lock()

        existing = list(sink.read_all())
        report = verify_events(existing)
        if not report.ok:
            raise AuditWriteError(
                f"refusing to append to a broken audit chain at seq "
                f"{report.first_bad_seq}: {report.problem}"
            )
        self._next_seq = len(existing)
        self._last_hash = existing[-1].hash if existing else GENESIS_HASH

    def record(
        self,
        *,
        session_id: str,
        call_id: str,
        event_type: AuditEventType,
        payload: dict[str, Any],
    ) -> AuditEvent:
        """Redact, chain, hash and durably store one event."""
        with self._lock:
            try:
                safe_payload = self._redactor.redact(payload)
                seq = self._next_seq
                ts_ns = self._clock.now_ns()
                event_hash = compute_event_hash(
                    seq=seq,
                    ts_ns=ts_ns,
                    session_id=session_id,
                    call_id=call_id,
                    event_type=event_type,
                    payload=safe_payload,
                    prev_hash=self._last_hash,
                )
                event = AuditEvent(
                    seq=seq,
                    ts_ns=ts_ns,
                    session_id=session_id,
                    call_id=call_id,
                    event_type=event_type,
                    payload=safe_payload,
                    prev_hash=self._last_hash,
                    hash=event_hash,
                )
                self._sink.append(event)
            except Exception as exc:
                raise AuditWriteError(f"failed to record {event_type}: {exc}") from exc
            self._next_seq += 1
            self._last_hash = event_hash
            return event

    def events(self) -> list[AuditEvent]:
        return list(self._sink.read_all())

    def verify(self) -> VerificationReport:
        return verify_events(self._sink.read_all())
