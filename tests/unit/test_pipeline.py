"""Gateway pipeline invariants (see the module docstring of ars.gateway.pipeline).

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import pytest

from ars.audit import AuditEventType, AuditLog, AuditWriteError
from ars.core import (
    BOTTOM,
    TOP,
    ExecutionStatus,
    ManualClock,
    ReasonCode,
    StageKind,
    StageResult,
    StageSignal,
    ToolOutput,
    Verdict,
)
from ars.gateway import Gateway, PipelineConfigurationError
from fakes import (
    CallableStage,
    FailOnEventSink,
    FixedStage,
    FuncPostStage,
    RecordingExecutor,
    make_audit,
    make_call,
)

K = StageKind
S = StageSignal


def grant_policy() -> FixedStage:
    return FixedStage(K.POLICY, S.GRANT, ReasonCode.POLICY_ALLOW)


# --------------------------------------------------------- invariant 1: ordering


def test_misordered_stages_are_rejected_at_construction() -> None:
    audit, _ = make_audit()
    with pytest.raises(PipelineConfigurationError, match="out of order"):
        Gateway(
            audit=audit,
            executor=RecordingExecutor(),
            # Egress after credentials would let the credential broker run first.
            stages=[grant_policy(), FixedStage(K.CREDENTIALS), FixedStage(K.EGRESS)],
        )


def test_duplicate_stages_are_rejected() -> None:
    audit, _ = make_audit()
    with pytest.raises(PipelineConfigurationError, match="duplicate"):
        Gateway(audit=audit, executor=RecordingExecutor(), stages=[grant_policy(), grant_policy()])


def test_post_stage_in_pre_slot_is_rejected() -> None:
    audit, _ = make_audit()
    with pytest.raises(PipelineConfigurationError, match="not a pre-execution stage"):
        Gateway(audit=audit, executor=RecordingExecutor(), stages=[FixedStage(K.RESPONSE_LABEL)])


def test_stages_run_in_configured_canonical_order() -> None:
    order: list[str] = []

    def stage(kind: StageKind, signal: StageSignal = S.CONTINUE) -> CallableStage:
        def fn(_ctx: object) -> StageResult:
            order.append(kind.value)
            return StageResult(stage=kind, signal=signal, reason=ReasonCode.OK)

        return CallableStage(kind, fn)

    audit, _ = make_audit()
    gw = Gateway(
        audit=audit,
        executor=RecordingExecutor(),
        stages=[
            stage(K.IDENTITY),
            stage(K.VALIDATION),
            stage(K.POLICY, S.GRANT),
            stage(K.BUDGET),
            stage(K.EGRESS),
            stage(K.CREDENTIALS),
        ],
    )
    assert gw.handle(make_call()).decision.verdict is Verdict.ALLOW
    assert order == ["identity", "validation", "policy", "budget", "egress", "credentials"]


# ----------------------------------------------------- invariant 2: default deny


def test_empty_pipeline_denies_and_never_executes() -> None:
    audit, _ = make_audit()
    executor = RecordingExecutor()
    result = Gateway(audit=audit, executor=executor).handle(make_call())
    assert result.decision.verdict is Verdict.DENY
    assert result.decision.reason is ReasonCode.DEFAULT_DENY
    assert result.status is ExecutionStatus.NOT_EXECUTED
    assert executor.invocations == []


def test_all_continue_without_grant_is_denied() -> None:
    audit, _ = make_audit()
    executor = RecordingExecutor()
    gw = Gateway(
        audit=audit,
        executor=executor,
        stages=[FixedStage(K.IDENTITY), FixedStage(K.VALIDATION), FixedStage(K.POLICY)],
    )
    result = gw.handle(make_call())
    assert result.decision.reason is ReasonCode.DEFAULT_DENY
    assert executor.invocations == []


def test_grant_allows_and_executes() -> None:
    audit, _ = make_audit()
    executor = RecordingExecutor()
    result = Gateway(audit=audit, executor=executor, stages=[grant_policy()]).handle(make_call())
    assert result.decision.verdict is Verdict.ALLOW
    assert result.status is ExecutionStatus.COMPLETED
    assert result.output == executor.output
    assert len(executor.invocations) == 1


def test_deny_short_circuits_later_stages() -> None:
    audit, _ = make_audit()
    later = FixedStage(K.POLICY, S.GRANT)
    gw = Gateway(
        audit=audit,
        executor=RecordingExecutor(),
        stages=[FixedStage(K.VALIDATION, S.DENY, ReasonCode.INVALID_ARGUMENTS), later],
    )
    result = gw.handle(make_call())
    assert result.decision.verdict is Verdict.DENY
    assert result.decision.deciding_stage is K.VALIDATION
    assert later.calls == 0


def test_stage_after_grant_can_still_deny() -> None:
    """A policy grant does not override the egress check (the flagship case)."""
    audit, _ = make_audit()
    executor = RecordingExecutor()
    gw = Gateway(
        audit=audit,
        executor=executor,
        stages=[grant_policy(), FixedStage(K.EGRESS, S.DENY, ReasonCode.EGRESS_BLOCKED)],
    )
    result = gw.handle(make_call(tool="http_post", url="https://external.example"))
    assert result.decision.verdict is Verdict.DENY
    assert result.decision.reason is ReasonCode.EGRESS_BLOCKED
    assert executor.invocations == []


# -------------------------------------------------- invariant 3: signal ownership


@pytest.mark.parametrize("kind", [K.IDENTITY, K.VALIDATION, K.BUDGET, K.EGRESS, K.CREDENTIALS])
def test_only_policy_may_grant(kind: StageKind) -> None:
    audit, _ = make_audit()
    executor = RecordingExecutor()
    gw = Gateway(audit=audit, executor=executor, stages=[FixedStage(kind, S.GRANT)])
    result = gw.handle(make_call())
    assert result.decision.verdict is Verdict.DENY
    assert result.decision.reason is ReasonCode.SIGNAL_NOT_PERMITTED
    assert executor.invocations == []


def test_only_approval_stage_may_approve() -> None:
    audit, _ = make_audit()
    gw = Gateway(
        audit=audit,
        executor=RecordingExecutor(),
        stages=[FixedStage(K.POLICY, S.REQUIRE_APPROVAL), FixedStage(K.BUDGET, S.APPROVED)],
    )
    result = gw.handle(make_call())
    assert result.decision.reason is ReasonCode.SIGNAL_NOT_PERMITTED


# -------------------------------------------------------- approval semantics


def test_policy_requiring_approval_without_approval_stage_is_pending() -> None:
    audit, _ = make_audit()
    executor = RecordingExecutor()
    gw = Gateway(audit=audit, executor=executor, stages=[FixedStage(K.POLICY, S.REQUIRE_APPROVAL)])
    result = gw.handle(make_call(tool="send_email"))
    assert result.decision.verdict is Verdict.PENDING_APPROVAL
    assert result.status is ExecutionStatus.NOT_EXECUTED
    assert executor.invocations == []


def test_policy_approval_then_approved_executes() -> None:
    audit, _ = make_audit()
    executor = RecordingExecutor()
    gw = Gateway(
        audit=audit,
        executor=executor,
        stages=[FixedStage(K.POLICY, S.REQUIRE_APPROVAL), FixedStage(K.APPROVAL, S.APPROVED)],
    )
    result = gw.handle(make_call(tool="send_email"))
    assert result.decision.verdict is Verdict.ALLOW
    assert len(executor.invocations) == 1


def test_approval_stage_withholding_approval_is_pending() -> None:
    audit, _ = make_audit()
    gw = Gateway(
        audit=audit,
        executor=RecordingExecutor(),
        stages=[
            FixedStage(K.POLICY, S.REQUIRE_APPROVAL),
            FixedStage(K.APPROVAL, S.REQUIRE_APPROVAL, ReasonCode.APPROVAL_REQUIRED),
        ],
    )
    assert gw.handle(make_call()).decision.verdict is Verdict.PENDING_APPROVAL


def test_approving_when_nothing_was_required_is_a_contract_violation() -> None:
    audit, _ = make_audit()
    gw = Gateway(
        audit=audit,
        executor=RecordingExecutor(),
        stages=[grant_policy(), FixedStage(K.APPROVAL, S.APPROVED)],
    )
    result = gw.handle(make_call())
    assert result.decision.verdict is Verdict.DENY
    assert result.decision.reason is ReasonCode.STAGE_CONTRACT_VIOLATION


def test_approval_does_not_bypass_later_denial() -> None:
    audit, _ = make_audit()
    executor = RecordingExecutor()
    gw = Gateway(
        audit=audit,
        executor=executor,
        stages=[
            FixedStage(K.POLICY, S.REQUIRE_APPROVAL),
            FixedStage(K.APPROVAL, S.APPROVED),
            FixedStage(K.BUDGET, S.DENY, ReasonCode.BUDGET_EXCEEDED),
        ],
    )
    assert gw.handle(make_call()).decision.reason is ReasonCode.BUDGET_EXCEEDED
    assert executor.invocations == []


# ------------------------------------------------------- invariant 4: fail closed


def test_stage_exception_denies() -> None:
    def boom(_ctx: object) -> StageResult:
        raise RuntimeError("policy file unreadable")

    audit, _ = make_audit()
    executor = RecordingExecutor()
    gw = Gateway(audit=audit, executor=executor, stages=[CallableStage(K.POLICY, boom)])
    result = gw.handle(make_call())
    assert result.decision.verdict is Verdict.DENY
    assert result.decision.reason is ReasonCode.STAGE_ERROR
    assert "policy file unreadable" in result.decision.detail
    assert executor.invocations == []


def test_exception_after_grant_still_denies() -> None:
    def boom(_ctx: object) -> StageResult:
        raise KeyError("ledger")

    audit, _ = make_audit()
    executor = RecordingExecutor()
    gw = Gateway(
        audit=audit,
        executor=executor,
        stages=[grant_policy(), CallableStage(K.EGRESS, boom)],
    )
    assert gw.handle(make_call()).decision.reason is ReasonCode.STAGE_ERROR
    assert executor.invocations == []


@pytest.mark.parametrize(
    "bad_return",
    [
        None,
        True,
        "grant",
        {"signal": "grant"},
        StageResult(stage=K.IDENTITY, signal=S.CONTINUE, reason=ReasonCode.OK),
    ],
)
def test_wrong_return_type_or_stage_kind_denies(bad_return: object) -> None:
    audit, _ = make_audit()
    executor = RecordingExecutor()
    gw = Gateway(
        audit=audit,
        executor=executor,
        stages=[CallableStage(K.POLICY, lambda _ctx: bad_return)],
    )
    result = gw.handle(make_call())
    assert result.decision.reason is ReasonCode.STAGE_CONTRACT_VIOLATION
    assert executor.invocations == []


# ---------------------------------------- invariant 5: audit before side effects


def test_decision_audit_failure_prevents_execution() -> None:
    audit = AuditLog(FailOnEventSink(AuditEventType.DECISION.value), ManualClock())
    executor = RecordingExecutor()
    gw = Gateway(audit=audit, executor=executor, stages=[grant_policy()])
    with pytest.raises(AuditWriteError):
        gw.handle(make_call())
    assert executor.invocations == []


def test_decision_is_recorded_before_execution_starts() -> None:
    audit, _ = make_audit()
    Gateway(audit=audit, executor=RecordingExecutor(), stages=[grant_policy()]).handle(make_call())
    types = [e.event_type for e in audit.events()]
    assert types.index(AuditEventType.DECISION) < types.index(AuditEventType.EXECUTION_STARTED)


def test_every_call_produces_a_verifiable_trail() -> None:
    audit, _ = make_audit()
    gw = Gateway(
        audit=audit,
        executor=RecordingExecutor(),
        stages=[FixedStage(K.IDENTITY), FixedStage(K.VALIDATION), grant_policy()],
    )
    gw.handle(make_call("c1"))
    gw.handle(make_call("c2"))
    assert audit.verify().ok
    types = [e.event_type for e in audit.events() if e.call_id == "c1"]
    assert types == [
        AuditEventType.REQUEST_RECEIVED,
        AuditEventType.STAGE_RESULT,
        AuditEventType.STAGE_RESULT,
        AuditEventType.STAGE_RESULT,
        AuditEventType.DECISION,
        AuditEventType.EXECUTION_STARTED,
        AuditEventType.EXECUTION_RESULT,
    ]


# ------------------------------------ invariant 6: post-stage failure withholds


def test_executor_failure_is_reported_not_raised() -> None:
    audit, _ = make_audit()
    gw = Gateway(
        audit=audit,
        executor=RecordingExecutor(raises=TimeoutError("upstream")),
        stages=[grant_policy()],
    )
    result = gw.handle(make_call())
    assert result.status is ExecutionStatus.EXECUTION_FAILED
    assert result.output is None
    assert AuditEventType.EXECUTION_ERROR in [e.event_type for e in audit.events()]


def test_post_stage_failure_withholds_output() -> None:
    def boom(_ctx: object, _out: ToolOutput) -> ToolOutput:
        raise RuntimeError("labeller crashed")

    audit, _ = make_audit()
    gw = Gateway(
        audit=audit,
        executor=RecordingExecutor(output=ToolOutput(content="SECRET=abc", label=BOTTOM)),
        stages=[grant_policy()],
        post_stages=[FuncPostStage(K.RESPONSE_LABEL, boom)],
    )
    result = gw.handle(make_call())
    assert result.status is ExecutionStatus.OUTPUT_WITHHELD
    assert result.output is None


def test_post_stage_can_relabel_output() -> None:
    audit, _ = make_audit()
    gw = Gateway(
        audit=audit,
        executor=RecordingExecutor(output=ToolOutput(content="page", label=BOTTOM)),
        stages=[grant_policy()],
        post_stages=[
            FuncPostStage(K.RESPONSE_LABEL, lambda _c, out: out.model_copy(update={"label": TOP}))
        ],
    )
    result = gw.handle(make_call())
    assert result.output is not None and result.output.label == TOP


# ---------------------------------------- invariant 7: no raw output in the log


def test_audit_log_stores_output_fingerprint_not_content() -> None:
    secret = "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG"
    audit, _ = make_audit()
    gw = Gateway(
        audit=audit,
        executor=RecordingExecutor(output=ToolOutput(content={"file": secret})),
        stages=[grant_policy()],
    )
    gw.handle(make_call())
    dumped = "".join(e.model_dump_json() for e in audit.events())
    assert secret not in dumped
    result_event = next(
        e for e in audit.events() if e.event_type is AuditEventType.EXECUTION_RESULT
    )
    assert len(str(result_event.payload["content_sha256"])) == 64
