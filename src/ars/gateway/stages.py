"""Interfaces implemented by pipeline stages and executors.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from ars.core.types import StageKind, StageResult, ToolCall, ToolOutput


@dataclass
class RequestContext:
    """Per-call state shared by stages.

    ``call`` is immutable. ``annotations`` lets an earlier stage hand derived
    facts to a later one (for example, VALIDATION stores the resolved file
    path so POLICY evaluates the path that will actually be used, not the
    raw string the agent sent).
    """

    call: ToolCall
    annotations: dict[str, Any] = field(default_factory=dict)


class Stage(Protocol):
    """A pre-execution stage. Decides whether the call may proceed."""

    @property
    def kind(self) -> StageKind: ...

    def evaluate(self, ctx: RequestContext) -> StageResult: ...


class Executor(Protocol):
    """Runs an authorised call against a (simulated) tool."""

    def execute(self, ctx: RequestContext) -> ToolOutput: ...


class PostStage(Protocol):
    """A post-execution stage. Labels, filters or records tool output.

    Returns the (possibly transformed) output that later stages, and finally
    the agent, will see.
    """

    @property
    def kind(self) -> StageKind: ...

    def process(self, ctx: RequestContext, output: ToolOutput) -> ToolOutput: ...
