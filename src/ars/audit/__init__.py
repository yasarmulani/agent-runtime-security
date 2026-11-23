"""Tamper-evident, append-only audit log.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from ars.audit.log import (
    GENESIS_HASH,
    AuditEvent,
    AuditEventType,
    AuditLog,
    AuditWriteError,
    VerificationReport,
    compute_event_hash,
    verify_events,
)
from ars.audit.redaction import KeyRedactor, NoRedaction, Redactor
from ars.audit.sinks import AuditSink, JsonlFileSink, MemorySink

__all__ = [
    "GENESIS_HASH",
    "AuditEvent",
    "AuditEventType",
    "AuditLog",
    "AuditSink",
    "AuditWriteError",
    "JsonlFileSink",
    "KeyRedactor",
    "MemorySink",
    "NoRedaction",
    "Redactor",
    "VerificationReport",
    "compute_event_hash",
    "verify_events",
]
