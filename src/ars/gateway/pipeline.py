"""The gateway: a fixed-order, default-deny, fail-closed pipeline.

Invariants enforced here (each has a test in ``tests/unit/test_pipeline.py``):

1. Stages run in the canonical order of ``PRE_EXECUTION_ORDER`` and
   ``POST_EXECUTION_ORDER``. A misordered or duplicated configuration is
   rejected at construction time, not at request time (ADR-001).
2. A call executes only if the POLICY stage emitted GRANT (or
   REQUIRE_APPROVAL followed by APPROVED) and no stage denied it. Absence
   of a grant is a denial (ADR-002).
3. GRANT may only come from POLICY and APPROVED only from APPROVAL. Any
   other stage emitting them is treated as a denial.
4. A stage that raises, returns the wrong type, or reports the wrong stage
   kind causes a denial (ADR-003).
5. The decision is written to the audit log before the executor is called.
   If that write fails, the executor is never called.
6. If a post-execution stage fails, the tool output is withheld from the
   agent rather than returned unlabelled.
7. The audit log records hashes and sizes of tool output and of free-text
   payload arguments (``content``, ``body``, ``subject``), never the raw
   text (ADR-006).

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict

from ars.audit.log import AuditEventType, AuditLog
from ars.core.canonical import canonical_json, sha256_hex
from ars.core.types import (
    POST_EXECUTION_ORDER,
    PRE_EXECUTION_ORDER,
    Decision,
    ExecutionStatus,
    ReasonCode,
    StageKind,
    StageResult,
    StageSignal,
    ToolCall,
    ToolOutput,
    Verdict,
    model_payload,
)
from ars.gateway.stages import Executor, PostStage, RequestContext, Stage

_SIGNAL_OWNERS: dict[StageSignal, StageKind] = {
    StageSignal.GRANT: StageKind.POLICY,
    StageSignal.APPROVED: StageKind.APPROVAL,
}


DEFAULT_PAYLOAD_FIELDS: tuple[str, ...] = ("content", "body", "subject")
"""Argument names whose values are free-text payloads. They are audited as
SHA-256 plus size, never verbatim, because an exfiltration attempt carries
the secret in exactly these fields (ADR-006)."""


class PipelineConfigurationError(ValueError):
    """The stages supplied to the gateway violate the canonical order."""


class GatewayResult(BaseModel):
    """Everything the caller (the agent adapter) gets back for one call."""

    model_config = ConfigDict(frozen=True)

    decision: Decision
    status: ExecutionStatus
    output: ToolOutput | None = None


def _check_order(kinds: Sequence[StageKind], canonical: Sequence[StageKind], label: str) -> None:
    positions: list[int] = []
    for kind in kinds:
        if kind not in canonical:
            raise PipelineConfigurationError(f"{kind.value!r} is not a {label} stage")
        positions.append(canonical.index(kind))
    if len(set(positions)) != len(positions):
        raise PipelineConfigurationError(f"duplicate {label} stage in {[k.value for k in kinds]}")
    if positions != sorted(positions):
        expected = [k.value for k in canonical if k in kinds]
        raise PipelineConfigurationError(
            f"{label} stages out of order: got {[k.value for k in kinds]}, expected {expected}"
        )


class Gateway:
    """Mediates every tool call between an agent and its tools."""

    def __init__(
        self,
        *,
        audit: AuditLog,
        executor: Executor,
        stages: Sequence[Stage] = (),
        post_stages: Sequence[PostStage] = (),
        payload_fields: Sequence[str] = DEFAULT_PAYLOAD_FIELDS,
    ) -> None:
        _check_order([s.kind for s in stages], PRE_EXECUTION_ORDER, "pre-execution")
        _check_order([s.kind for s in post_stages], POST_EXECUTION_ORDER, "post-execution")
        self._audit = audit
        self._executor = executor
        self._stages = tuple(stages)
        self._post_stages = tuple(post_stages)
        self._payload_fields = frozenset(payload_fields)

    # ------------------------------------------------------------------ public

    def handle(self, call: ToolCall) -> GatewayResult:
        """Decide on, and if allowed execute, a single tool call."""
        ctx = RequestContext(call=call)
        self._record(call, AuditEventType.REQUEST_RECEIVED, {"call": self._request_record(call)})

        decision = self._decide(ctx)
        # Invariant 5: the decision is durable before any side effect.
        self._record(call, AuditEventType.DECISION, {"decision": model_payload(decision)})

        if decision.verdict is not Verdict.ALLOW:
            return GatewayResult(decision=decision, status=ExecutionStatus.NOT_EXECUTED)
        return self._execute(ctx, decision)

    # --------------------------------------------------------------- decision

    def _decide(self, ctx: RequestContext) -> Decision:
        call = ctx.call
        trace: list[StageResult] = []
        granted = False
        approval_outstanding = False

        def finish(
            verdict: Verdict, reason: ReasonCode, stage: StageKind | None, detail: str = ""
        ) -> Decision:
            return Decision(
                call_id=call.call_id,
                verdict=verdict,
                reason=reason,
                deciding_stage=stage,
                detail=detail,
                trace=tuple(trace),
            )

        for stage in self._stages:
            result = self._run_stage(stage, ctx)
            trace.append(result)
            self._record(call, AuditEventType.STAGE_RESULT, {"result": model_payload(result)})

            signal = result.signal
            if signal is StageSignal.DENY:
                return finish(Verdict.DENY, result.reason, result.stage, result.detail)

            if signal is StageSignal.GRANT:
                granted = True
            elif signal is StageSignal.REQUIRE_APPROVAL:
                if result.stage is StageKind.POLICY:
                    granted = True
                    approval_outstanding = True
                else:
                    return finish(
                        Verdict.PENDING_APPROVAL, result.reason, result.stage, result.detail
                    )
            elif signal is StageSignal.APPROVED:
                if not approval_outstanding:
                    # Approving something nobody asked to approve is a contract bug.
                    violation = StageResult(
                        stage=result.stage,
                        signal=StageSignal.DENY,
                        reason=ReasonCode.STAGE_CONTRACT_VIOLATION,
                        detail="APPROVED emitted with no outstanding approval requirement",
                    )
                    trace.append(violation)
                    self._record(
                        call, AuditEventType.STAGE_RESULT, {"result": model_payload(violation)}
                    )
                    return finish(Verdict.DENY, violation.reason, violation.stage, violation.detail)
                approval_outstanding = False

        if not granted:
            return finish(
                Verdict.DENY,
                ReasonCode.DEFAULT_DENY,
                None,
                "no stage granted this call; absence of a grant is a denial",
            )
        if approval_outstanding:
            return finish(
                Verdict.PENDING_APPROVAL,
                ReasonCode.APPROVAL_REQUIRED,
                StageKind.POLICY,
                "policy requires human approval and none was recorded",
            )
        return finish(Verdict.ALLOW, ReasonCode.POLICY_ALLOW, StageKind.POLICY)

    def _run_stage(self, stage: Stage, ctx: RequestContext) -> StageResult:
        kind = stage.kind
        try:
            result = stage.evaluate(ctx)
        except Exception as exc:  # noqa: BLE001 - fail closed on anything
            return StageResult(
                stage=kind,
                signal=StageSignal.DENY,
                reason=ReasonCode.STAGE_ERROR,
                detail=f"{type(exc).__name__}: {exc}"[:500],
            )

        if not isinstance(result, StageResult) or result.stage is not kind:
            got = result.stage.value if isinstance(result, StageResult) else type(result).__name__
            return StageResult(
                stage=kind,
                signal=StageSignal.DENY,
                reason=ReasonCode.STAGE_CONTRACT_VIOLATION,
                detail=f"stage {kind.value!r} returned {got!r}",
            )

        owner = _SIGNAL_OWNERS.get(result.signal)
        if owner is not None and owner is not kind:
            return StageResult(
                stage=kind,
                signal=StageSignal.DENY,
                reason=ReasonCode.SIGNAL_NOT_PERMITTED,
                detail=f"{result.signal.value!r} may only be emitted by {owner.value!r}",
            )
        return result

    # -------------------------------------------------------------- execution

    def _execute(self, ctx: RequestContext, decision: Decision) -> GatewayResult:
        call = ctx.call
        self._record(call, AuditEventType.EXECUTION_STARTED, {"tool": call.tool})
        try:
            output = self._executor.execute(ctx)
            if not isinstance(output, ToolOutput):
                raise TypeError(f"executor returned {type(output).__name__}, not ToolOutput")
        except Exception as exc:  # noqa: BLE001
            self._record(
                call,
                AuditEventType.EXECUTION_ERROR,
                {"error": f"{type(exc).__name__}: {exc}"[:500]},
            )
            return GatewayResult(decision=decision, status=ExecutionStatus.EXECUTION_FAILED)

        self._record(call, AuditEventType.EXECUTION_RESULT, _output_fingerprint(output))

        for post in self._post_stages:
            try:
                output = post.process(ctx, output)
                if not isinstance(output, ToolOutput):
                    raise TypeError(f"post-stage returned {type(output).__name__}")
            except Exception as exc:  # noqa: BLE001
                self._record(
                    call,
                    AuditEventType.POST_STAGE_ERROR,
                    {"stage": post.kind.value, "error": f"{type(exc).__name__}: {exc}"[:500]},
                )
                return GatewayResult(decision=decision, status=ExecutionStatus.OUTPUT_WITHHELD)
            self._record(
                call,
                AuditEventType.POST_STAGE_RESULT,
                {"stage": post.kind.value, **_output_fingerprint(output)},
            )

        return GatewayResult(decision=decision, status=ExecutionStatus.COMPLETED, output=output)

    # ---------------------------------------------------------------- helpers

    def _request_record(self, call: ToolCall) -> dict[str, Any]:
        """The call as audited: free-text payload arguments are fingerprinted, not stored."""
        record = model_payload(call)
        args = record["args"]
        for name in self._payload_fields:
            value = args.get(name)
            if isinstance(value, str):
                encoded = value.encode("utf-8")
                args[name] = {"sha256": sha256_hex(encoded), "bytes": len(encoded)}
        return record

    def _record(self, call: ToolCall, event_type: AuditEventType, payload: dict[str, Any]) -> None:
        self._audit.record(
            session_id=call.session_id,
            call_id=call.call_id,
            event_type=event_type,
            payload=payload,
        )


def _output_fingerprint(output: ToolOutput) -> dict[str, Any]:
    """Describe tool output for the audit log without storing its content."""
    encoded = canonical_json(output.content)
    return {
        "content_sha256": sha256_hex(encoded),
        "content_bytes": len(encoded),
        "label": model_payload(output.label),
    }
