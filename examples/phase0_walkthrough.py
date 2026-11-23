"""Phase 0 walkthrough: what the pipeline skeleton guarantees today.

Run with ``make demo``. The stages here are hand-written stand-ins: the real
identity, validation, policy, budget and egress stages arrive in Phases 1-2.
What this script demonstrates is the pipeline itself:

  1. Default deny     - no policy grant means no execution.
  2. Grant            - a policy grant lets the call execute.
  3. Deny after grant - a later stage (egress) can still block a granted call.
  4. Fail closed      - a crashing stage results in a denial, not an allow.
  5. Audit integrity  - the trail verifies; editing one event is detected.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from dataclasses import dataclass

from ars.audit import AuditLog, MemorySink
from ars.core import (
    ManualClock,
    Principal,
    ReasonCode,
    StageKind,
    StageResult,
    StageSignal,
    ToolCall,
    ToolOutput,
)
from ars.gateway import Gateway, GatewayResult, RequestContext


@dataclass
class StandIn:
    kind: StageKind
    signal: StageSignal
    reason: ReasonCode = ReasonCode.OK
    detail: str = ""

    def evaluate(self, ctx: RequestContext) -> StageResult:
        return StageResult(
            stage=self.kind, signal=self.signal, reason=self.reason, detail=self.detail
        )


class Crashing:
    kind = StageKind.EGRESS

    def evaluate(self, ctx: RequestContext) -> StageResult:
        raise RuntimeError("provenance ledger unavailable")


class EchoExecutor:
    def execute(self, ctx: RequestContext) -> ToolOutput:
        return ToolOutput(content={"tool": ctx.call.tool, "status": "simulated"})


def call(n: int, tool: str, **args: object) -> ToolCall:
    return ToolCall(
        call_id=f"call_{n:03d}",
        session_id="demo_session",
        principal=Principal(user_id="alice", agent_id="assistant"),
        tool=tool,
        args=args,  # type: ignore[arg-type]
    )


def show(title: str, result: GatewayResult) -> None:
    d = result.decision
    stage = d.deciding_stage.value if d.deciding_stage else "-"
    print(f"\n{title}")
    print(f"  verdict : {d.verdict.value.upper()}")
    print(f"  reason  : {d.reason.value}  (stage: {stage})")
    print(f"  status  : {result.status.value}")
    if d.detail:
        print(f"  detail  : {d.detail}")


def main() -> None:
    print("=" * 66)
    print(" Agent Runtime Security - Phase 0 walkthrough")
    print(" Developed by: Yasar Mulani")
    print("=" * 66)

    sink = MemorySink()
    audit = AuditLog(sink, ManualClock())
    executor = EchoExecutor()
    grant = StandIn(StageKind.POLICY, StageSignal.GRANT, ReasonCode.POLICY_ALLOW)

    no_policy = Gateway(audit=audit, executor=executor)
    show(
        "[1] No policy configured, agent calls read_file",
        no_policy.handle(call(1, "read_file", path="/docs/readme.md")),
    )

    allow = Gateway(audit=audit, executor=executor, stages=[grant])
    show(
        "[2] Policy grants read_file",
        allow.handle(call(2, "read_file", path="/docs/readme.md")),
    )

    egress = Gateway(
        audit=audit,
        executor=executor,
        stages=[
            grant,
            StandIn(
                StageKind.EGRESS,
                StageSignal.DENY,
                ReasonCode.EGRESS_BLOCKED,
                "session holds SECRET data; destination is external",
            ),
        ],
    )
    show(
        "[3] Policy grants http_post, but egress stage blocks it",
        egress.handle(call(3, "http_post", url="https://external.example", body="...")),
    )

    crash = Gateway(audit=audit, executor=executor, stages=[grant, Crashing()])
    show(
        "[4] Egress stage crashes mid-evaluation",
        crash.handle(call(4, "http_post", url="https://external.example", body="...")),
    )

    print("\n[5] Audit trail")
    report = audit.verify()
    print(f"  events recorded : {report.events_checked}")
    print(f"  chain verifies  : {report.ok}")

    victim = audit.events()[3]
    forged = victim.model_copy(update={"payload": {"note": "nothing to see here"}})
    sink._replace(3, forged)
    report = audit.verify()
    print("  ...editing event seq=3 in place...")
    print(f"  chain verifies  : {report.ok}")
    print(f"  first bad seq   : {report.first_bad_seq}  ({report.problem})")
    print()


if __name__ == "__main__":
    main()
