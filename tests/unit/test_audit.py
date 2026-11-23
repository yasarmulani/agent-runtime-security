"""Audit log: chaining, tamper detection, resumption, redaction, failure.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from pathlib import Path

import pytest

from ars.audit import (
    GENESIS_HASH,
    AuditEventType,
    AuditLog,
    AuditWriteError,
    JsonlFileSink,
    KeyRedactor,
    MemorySink,
    verify_events,
)
from ars.audit.redaction import REDACTED
from ars.core import ManualClock
from fakes import FailOnEventSink


def _fill(log: AuditLog, n: int) -> None:
    for i in range(n):
        log.record(
            session_id="s1",
            call_id=f"c{i}",
            event_type=AuditEventType.STAGE_RESULT,
            payload={"i": i},
        )


@pytest.fixture
def log_and_sink() -> tuple[AuditLog, MemorySink]:
    sink = MemorySink()
    log = AuditLog(sink, ManualClock())
    _fill(log, 5)
    return log, sink


def test_fresh_chain_verifies_and_links(log_and_sink: tuple[AuditLog, MemorySink]) -> None:
    log, _ = log_and_sink
    events = log.events()
    assert log.verify().ok
    assert events[0].prev_hash == GENESIS_HASH
    for prev, cur in zip(events, events[1:], strict=False):
        assert cur.prev_hash == prev.hash
        assert cur.seq == prev.seq + 1


def test_empty_chain_verifies() -> None:
    assert verify_events([]).ok


def test_modified_payload_is_detected(log_and_sink: tuple[AuditLog, MemorySink]) -> None:
    log, sink = log_and_sink
    original = log.events()[2]
    sink._replace(2, original.model_copy(update={"payload": {"i": 999}}))
    report = log.verify()
    assert not report.ok
    assert report.first_bad_seq == 2
    assert "hash" in (report.problem or "")


def test_recomputed_self_hash_still_breaks_next_link(
    log_and_sink: tuple[AuditLog, MemorySink],
) -> None:
    """An attacker who fixes up one event's own hash is caught by its successor."""
    from ars.audit import compute_event_hash

    log, sink = log_and_sink
    e = log.events()[2]
    forged_payload = {"i": 999}
    forged_hash = compute_event_hash(
        seq=e.seq,
        ts_ns=e.ts_ns,
        session_id=e.session_id,
        call_id=e.call_id,
        event_type=e.event_type,
        payload=forged_payload,
        prev_hash=e.prev_hash,
    )
    sink._replace(2, e.model_copy(update={"payload": forged_payload, "hash": forged_hash}))
    report = log.verify()
    assert not report.ok
    assert report.first_bad_seq == 3


def test_deleted_event_is_detected(log_and_sink: tuple[AuditLog, MemorySink]) -> None:
    log, _ = log_and_sink
    events = log.events()
    del events[1]
    report = verify_events(events)
    assert not report.ok
    assert report.first_bad_seq == 1


def test_reordered_events_are_detected(log_and_sink: tuple[AuditLog, MemorySink]) -> None:
    log, _ = log_and_sink
    events = log.events()
    events[1], events[2] = events[2], events[1]
    assert not verify_events(events).ok


def test_truncation_is_not_detectable_without_an_external_anchor(
    log_and_sink: tuple[AuditLog, MemorySink],
) -> None:
    """Documented limitation (ADR-006): dropping the tail leaves a valid chain."""
    log, _ = log_and_sink
    assert verify_events(log.events()[:3]).ok


def test_file_sink_round_trip_and_resume(tmp_path: Path) -> None:
    path = tmp_path / "run.audit.jsonl"
    first = AuditLog(JsonlFileSink(path, fsync=False), ManualClock())
    _fill(first, 3)

    resumed = AuditLog(JsonlFileSink(path, fsync=False), ManualClock(start_ns=10_000))
    _fill(resumed, 2)

    events = resumed.events()
    assert [e.seq for e in events] == [0, 1, 2, 3, 4]
    assert resumed.verify().ok


def test_refuses_to_append_to_a_tampered_file(tmp_path: Path) -> None:
    path = tmp_path / "run.audit.jsonl"
    _fill(AuditLog(JsonlFileSink(path, fsync=False), ManualClock()), 3)
    lines = path.read_text().splitlines()
    lines[1] = lines[1].replace('"i":1', '"i":7')
    path.write_text("\n".join(lines) + "\n")

    with pytest.raises(AuditWriteError, match="broken audit chain"):
        AuditLog(JsonlFileSink(path, fsync=False), ManualClock())


def test_sensitive_keys_are_redacted_before_hashing() -> None:
    sink = MemorySink()
    log = AuditLog(sink, ManualClock(), redactor=KeyRedactor())
    log.record(
        session_id="s1",
        call_id="c1",
        event_type=AuditEventType.REQUEST_RECEIVED,
        payload={
            "args": {"url": "https://api.example", "headers": {"Authorization": "Bearer abc"}},
            "api_key": "sk-123",
            "nested": [{"Password": "hunter2"}],
        },
    )
    event = log.events()[0]
    serialised = event.model_dump_json()
    for secret in ("Bearer abc", "sk-123", "hunter2"):
        assert secret not in serialised
    assert event.payload["api_key"] == REDACTED
    assert event.payload["args"]["headers"]["Authorization"] == REDACTED  # type: ignore[index,call-overload]
    assert log.verify().ok


def test_sink_failure_raises_and_does_not_advance_chain() -> None:
    sink = FailOnEventSink(fail_on=AuditEventType.DECISION.value)
    log = AuditLog(sink, ManualClock())
    log.record(
        session_id="s1", call_id="c1", event_type=AuditEventType.REQUEST_RECEIVED, payload={}
    )
    with pytest.raises(AuditWriteError):
        log.record(session_id="s1", call_id="c1", event_type=AuditEventType.DECISION, payload={})
    log.record(session_id="s1", call_id="c2", event_type=AuditEventType.STAGE_RESULT, payload={})
    assert log.verify().ok
    assert [e.seq for e in log.events()] == [0, 1]
