"""Assemble a gateway from a policy and a simulated environment.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from ars.audit.log import AuditLog
from ars.gateway.pipeline import Gateway
from ars.policy.engine import IdentityStage, PolicyStage
from ars.policy.model import Policy
from ars.tools.environment import Environment, SimulatedToolExecutor
from ars.validation.stage import ValidationStage


def build_gateway(policy: Policy, env: Environment, audit: AuditLog) -> Gateway:
    """The Phase 1 pipeline: IDENTITY -> VALIDATION -> POLICY -> simulated executor.

    Budget, egress, credential and post-execution stages are added in Phase 2.
    """
    return Gateway(
        audit=audit,
        executor=SimulatedToolExecutor(env),
        stages=[IdentityStage(policy), ValidationStage(env.vfs), PolicyStage(policy)],
    )
