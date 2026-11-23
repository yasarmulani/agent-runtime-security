"""Two identical runs must produce identical audit trails (ADR-007).

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from ars.audit import AuditLog, MemorySink
from ars.core import ManualClock, ReasonCode, StageKind, StageSignal
from ars.gateway import Gateway
from fakes import FixedStage, RecordingExecutor, make_call


def _run() -> list[str]:
    audit = AuditLog(MemorySink(), ManualClock(start_ns=1_700_000_000_000, step_ns=250))
    gw = Gateway(
        audit=audit,
        executor=RecordingExecutor(),
        stages=[
            FixedStage(StageKind.VALIDATION),
            FixedStage(StageKind.POLICY, StageSignal.GRANT, ReasonCode.POLICY_ALLOW),
            FixedStage(StageKind.EGRESS, StageSignal.DENY, ReasonCode.EGRESS_BLOCKED),
        ],
    )
    gw.handle(make_call("c1", tool="read_file", path="/docs/a.md"))
    gw.handle(make_call("c2", tool="http_post", url="https://external.example", body="x"))
    return [e.hash for e in audit.events()]


def test_identical_runs_produce_identical_hash_chains() -> None:
    first, second = _run(), _run()
    assert first == second
    assert len(first) > 0
