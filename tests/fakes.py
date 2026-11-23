"""Test doubles for pipeline stages, executors and audit sinks.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from ars.audit import AuditEvent, AuditLog, MemorySink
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
from ars.gateway import RequestContext


def make_call(call_id: str = "call_1", tool: str = "read_file", **args: Any) -> ToolCall:
    return ToolCall(
        call_id=call_id,
        session_id="session_1",
        principal=Principal(user_id="alice", agent_id="assistant"),
        tool=tool,
        args=args or {"path": "/docs/readme.md"},
    )


def make_audit() -> tuple[AuditLog, MemorySink]:
    sink = MemorySink()
    return AuditLog(sink, ManualClock()), sink


@dataclass
class FixedStage:
    """Returns a fixed signal, recording that it ran."""

    kind: StageKind
    signal: StageSignal = StageSignal.CONTINUE
    reason: ReasonCode = ReasonCode.OK
    calls: int = 0

    def evaluate(self, ctx: RequestContext) -> StageResult:
        self.calls += 1
        return StageResult(stage=self.kind, signal=self.signal, reason=self.reason)


@dataclass
class CallableStage:
    kind: StageKind
    fn: Callable[[RequestContext], Any]

    def evaluate(self, ctx: RequestContext) -> Any:
        return self.fn(ctx)


@dataclass
class RecordingExecutor:
    output: ToolOutput = field(default_factory=lambda: ToolOutput(content={"ok": True}))
    raises: Exception | None = None
    invocations: list[ToolCall] = field(default_factory=list)

    def execute(self, ctx: RequestContext) -> ToolOutput:
        self.invocations.append(ctx.call)
        if self.raises is not None:
            raise self.raises
        return self.output


@dataclass
class FuncPostStage:
    kind: StageKind
    fn: Callable[[RequestContext, ToolOutput], Any]

    def process(self, ctx: RequestContext, output: ToolOutput) -> Any:
        return self.fn(ctx, output)


class FailOnEventSink(MemorySink):
    """Accepts events until it sees ``fail_on`` event type, then raises."""

    def __init__(self, fail_on: str) -> None:
        super().__init__()
        self._fail_on = fail_on

    def append(self, event: AuditEvent) -> None:
        if event.event_type.value == self._fail_on:
            raise OSError("disk full")
        super().append(event)

    def read_all(self) -> Iterator[AuditEvent]:
        return super().read_all()
