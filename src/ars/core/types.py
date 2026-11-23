"""Request, decision and result types.

These are the contracts between the agent adapter, the gateway pipeline, the
executor and the audit log. They are immutable once constructed.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from ars.core.labels import TOP, Label

_IDENT = r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Principal(_Frozen):
    """Who a tool call is made for, and by which agent (see ADR-002).

    The agent acts on behalf of ``user_id``. Effective permissions are the
    intersection of the user's grants and the agent's capabilities; the
    agent can never exceed the authority of the user it is acting for.
    """

    user_id: str = Field(pattern=_IDENT)
    agent_id: str = Field(pattern=_IDENT)


class ToolCall(_Frozen):
    """A single tool invocation requested by an agent.

    Arguments must be plain JSON so that they can be canonically hashed,
    validated and recorded without ambiguity.
    """

    call_id: str = Field(pattern=_IDENT)
    session_id: str = Field(pattern=_IDENT)
    principal: Principal
    tool: str = Field(pattern=_IDENT)
    args: dict[str, JsonValue] = Field(default_factory=dict)


class ToolOutput(_Frozen):
    """What a tool returned, plus the label the gateway assigns to it.

    The default label is ``TOP`` (SECRET/UNTRUSTED). An executor that does not
    explicitly label its output therefore produces the most restrictive data,
    never the least (see ADR-004).
    """

    content: JsonValue
    label: Label = TOP


class StageKind(StrEnum):
    """Pipeline stages, declared in their mandatory execution order (ADR-001)."""

    # Pre-execution stages: decide whether the call may run.
    IDENTITY = "identity"
    VALIDATION = "validation"
    POLICY = "policy"
    APPROVAL = "approval"
    BUDGET = "budget"
    EGRESS = "egress"
    CREDENTIALS = "credentials"
    # Post-execution stages: decide what the agent may see, and record provenance.
    RESPONSE_LABEL = "response_label"
    LEDGER_UPDATE = "ledger_update"


PRE_EXECUTION_ORDER: tuple[StageKind, ...] = (
    StageKind.IDENTITY,
    StageKind.VALIDATION,
    StageKind.POLICY,
    StageKind.APPROVAL,
    StageKind.BUDGET,
    StageKind.EGRESS,
    StageKind.CREDENTIALS,
)

POST_EXECUTION_ORDER: tuple[StageKind, ...] = (
    StageKind.RESPONSE_LABEL,
    StageKind.LEDGER_UPDATE,
)


class StageSignal(StrEnum):
    """What a pre-execution stage tells the pipeline to do next."""

    CONTINUE = "continue"
    """No objection; pass to the next stage. Grants nothing."""

    GRANT = "grant"
    """Authorise the call. Only the POLICY stage may emit this (ADR-002)."""

    REQUIRE_APPROVAL = "require_approval"
    """From POLICY: conditional grant pending human approval. From any other
    stage: halt and return a pending-approval verdict."""

    APPROVED = "approved"
    """Required approval is satisfied. Only the APPROVAL stage may emit this."""

    DENY = "deny"
    """Refuse the call. Any stage may emit this; it is final."""


class ReasonCode(StrEnum):
    """Machine-readable reasons attached to every stage result and decision."""

    OK = "ok"
    DEFAULT_DENY = "default_deny"
    POLICY_ALLOW = "policy_allow"
    POLICY_DENY = "policy_deny"
    APPROVAL_REQUIRED = "approval_required"
    APPROVAL_GRANTED = "approval_granted"
    INVALID_ARGUMENTS = "invalid_arguments"
    UNKNOWN_TOOL = "unknown_tool"
    UNKNOWN_PRINCIPAL = "unknown_principal"
    DELEGATION_NOT_PERMITTED = "delegation_not_permitted"
    BUDGET_EXCEEDED = "budget_exceeded"
    EGRESS_BLOCKED = "egress_blocked"
    CREDENTIAL_UNAVAILABLE = "credential_unavailable"
    STAGE_ERROR = "stage_error"
    STAGE_CONTRACT_VIOLATION = "stage_contract_violation"
    SIGNAL_NOT_PERMITTED = "signal_not_permitted"


class StageResult(_Frozen):
    """The outcome of one stage evaluating one call."""

    stage: StageKind
    signal: StageSignal
    reason: ReasonCode
    detail: str = ""
    data: dict[str, JsonValue] = Field(default_factory=dict)


class Verdict(StrEnum):
    """The gateway's final answer for a call."""

    ALLOW = "allow"
    DENY = "deny"
    PENDING_APPROVAL = "pending_approval"


class Decision(_Frozen):
    """The authorisation decision for a call, with the full stage trace."""

    call_id: str
    verdict: Verdict
    reason: ReasonCode
    deciding_stage: StageKind | None
    detail: str = ""
    trace: tuple[StageResult, ...] = ()


class ExecutionStatus(StrEnum):
    """What happened after the decision."""

    NOT_EXECUTED = "not_executed"
    """Verdict was not ALLOW; the tool was never invoked."""

    COMPLETED = "completed"
    """The tool ran and its output passed every post-execution stage."""

    EXECUTION_FAILED = "execution_failed"
    """The tool was invoked and raised. Side effects may have occurred."""

    OUTPUT_WITHHELD = "output_withheld"
    """The tool ran but a post-execution stage failed, so the output is not
    returned to the agent. Side effects may have occurred (ADR-003)."""


def model_payload(model: BaseModel) -> dict[str, Any]:
    """JSON-mode dump of a model, for audit payloads."""
    return model.model_dump(mode="json")
