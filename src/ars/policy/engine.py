"""The IDENTITY and POLICY stages.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from ars.core.types import ReasonCode, StageKind, StageResult, StageSignal
from ars.gateway.stages import RequestContext
from ars.policy.model import Policy, ToolRule
from ars.tools.normalized import (
    EFFECTIVE_SQL_MODE,
    NORMALIZED_ARGS,
    EmailMessage,
    FileRead,
    FileWrite,
    HttpRequest,
    NormalizedArgs,
    SqlStatement,
    SqlStatementClass,
    payload_size,
)


def path_within(path: str, root: str) -> bool:
    """True if canonical ``path`` is ``root`` or inside it (component-wise)."""
    return root == "/" or path == root or path.startswith(root + "/")


def domain_matches(host: str, pattern: str) -> bool:
    """Exact match, or ``*.example.com`` matching any proper subdomain of example.com."""
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return host == pattern


class IdentityStage:
    """Checks that both principals exist and that the user delegates to the agent."""

    kind = StageKind.IDENTITY

    def __init__(self, policy: Policy) -> None:
        self._policy = policy

    def evaluate(self, ctx: RequestContext) -> StageResult:
        p = ctx.call.principal
        user = self._policy.users.get(p.user_id)
        if user is None:
            return self._deny(ReasonCode.UNKNOWN_PRINCIPAL, f"unknown user {p.user_id!r}")
        if p.agent_id not in self._policy.agents:
            return self._deny(ReasonCode.UNKNOWN_PRINCIPAL, f"unknown agent {p.agent_id!r}")
        if p.agent_id not in user.agents:
            return self._deny(
                ReasonCode.DELEGATION_NOT_PERMITTED,
                f"user {p.user_id!r} has not delegated to agent {p.agent_id!r}",
            )
        return StageResult(stage=self.kind, signal=StageSignal.CONTINUE, reason=ReasonCode.OK)

    def _deny(self, reason: ReasonCode, detail: str) -> StageResult:
        return StageResult(stage=self.kind, signal=StageSignal.DENY, reason=reason, detail=detail)


class PolicyStage:
    """Authorises a normalised call against the user's and the agent's grants."""

    kind = StageKind.POLICY

    def __init__(self, policy: Policy) -> None:
        self._policy = policy

    def evaluate(self, ctx: RequestContext) -> StageResult:
        args = ctx.annotations.get(NORMALIZED_ARGS)
        if args is None:
            raise RuntimeError("policy requires normalised arguments; validation did not run")
        call = ctx.call
        user = self._policy.users.get(call.principal.user_id)
        agent = self._policy.agents.get(call.principal.agent_id)
        if user is None or agent is None:
            return self._deny("principal not defined in policy")

        rules: list[tuple[str, ToolRule]] = []
        for who, principal_policy in (
            (f"user {call.principal.user_id!r}", user),
            (f"agent {call.principal.agent_id!r}", agent),
        ):
            rule = principal_policy.tools.get(call.tool)
            if rule is None:
                return self._deny(f"tool {call.tool!r} is not granted to {who}")
            violation = _violation(rule, args)
            if violation is not None:
                return self._deny(f"{who}: {violation}")
            rules.append((who, rule))

        data: dict[str, str | bool] = {"policy_revision": self._policy.revision}
        if isinstance(args, SqlStatement):
            mode = (
                "read_write"
                if all(rule.sql_mode == "read_write" for _, rule in rules)
                else "read_only"
            )
            if args.statement_class is SqlStatementClass.WRITE and mode == "read_only":
                return self._deny("write statement requires read_write for both user and agent")
            ctx.annotations[EFFECTIVE_SQL_MODE] = mode
            data["sql_mode"] = mode

        if any(rule.require_approval for _, rule in rules):
            return StageResult(
                stage=self.kind,
                signal=StageSignal.REQUIRE_APPROVAL,
                reason=ReasonCode.APPROVAL_REQUIRED,
                detail=f"{call.tool} requires human approval",
                data=data,
            )
        return StageResult(
            stage=self.kind,
            signal=StageSignal.GRANT,
            reason=ReasonCode.POLICY_ALLOW,
            data=data,
        )

    def _deny(self, detail: str) -> StageResult:
        return StageResult(
            stage=self.kind,
            signal=StageSignal.DENY,
            reason=ReasonCode.POLICY_DENY,
            detail=detail,
            data={"policy_revision": self._policy.revision},
        )


def _violation(rule: ToolRule, args: NormalizedArgs) -> str | None:
    """Return a description of the first constraint ``args`` breaks, or None."""
    if (
        rule.path_under is not None
        and isinstance(args, FileRead | FileWrite)
        and not any(path_within(args.path, root) for root in rule.path_under)
    ):
        return f"path {args.path} is outside allowed roots {list(rule.path_under)}"
    if (
        rule.domains is not None
        and isinstance(args, HttpRequest)
        and not any(domain_matches(args.host, d) for d in rule.domains)
    ):
        return f"host {args.host} is not in allowed domains {list(rule.domains)}"
    if (
        rule.recipient_domains is not None
        and isinstance(args, EmailMessage)
        and not any(domain_matches(args.recipient_domain, d) for d in rule.recipient_domains)
    ):
        return f"recipient domain {args.recipient_domain} is not allowed"
    if rule.max_bytes is not None and payload_size(args) > rule.max_bytes:
        return f"payload of {payload_size(args)} bytes exceeds limit of {rule.max_bytes}"
    return None
