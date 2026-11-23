"""Helpers for end-to-end tests against the real Phase 1 pipeline.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ars.audit import AuditLog, MemorySink
from ars.core import ManualClock, Principal, ToolCall
from ars.gateway import Gateway, GatewayResult
from ars.policy import Policy, load_policy, parse_policy
from ars.runtime import build_gateway
from ars.tools import Environment
from ars.tools.demo_env import build_demo_environment

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_POLICY = REPO_ROOT / "policies" / "example.yaml"


@dataclass
class Runtime:
    gateway: Gateway
    env: Environment
    audit: AuditLog
    policy: Policy
    _ids: itertools.count[int] = field(default_factory=lambda: itertools.count(1))

    def call(
        self, tool: str, *, user: str = "alice", agent: str = "assistant", **args: Any
    ) -> GatewayResult:
        return self.gateway.handle(
            ToolCall(
                call_id=f"call_{next(self._ids):04d}",
                session_id="session_test",
                principal=Principal(user_id=user, agent_id=agent),
                tool=tool,
                args=args,
            )
        )


def make_runtime(policy_text: str | None = None) -> Runtime:
    policy = parse_policy(policy_text) if policy_text else load_policy(EXAMPLE_POLICY)
    env = build_demo_environment()
    audit = AuditLog(MemorySink(), ManualClock())
    return Runtime(gateway=build_gateway(policy, env, audit), env=env, audit=audit, policy=policy)
