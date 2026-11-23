"""Policy schema (ADR-005) and delegation semantics (ADR-010).

A policy grants tools to **users** and to **agents** separately. A call is
permitted only if the tool is granted to both the user and the agent, and
the call satisfies the constraints of both grants. Effective authority is
therefore the intersection of the two, which prevents a confused deputy.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import posixpath
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ars.tools.catalog import TOOLS

_DOMAIN_PATTERN = re.compile(r"^(\*\.)?([a-z0-9-]{1,63}\.)*[a-z0-9-]{1,63}$")
_IDENT = r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


SqlMode = Literal["read_only", "read_write"]


class ToolRule(_Strict):
    """Constraints on one tool for one principal.

    Only the constraints listed for the tool in ``ars.tools.catalog`` may be
    used, and the mandatory ones must be present. A grant is never unscoped.
    """

    path_under: list[str] | None = None
    domains: list[str] | None = None
    recipient_domains: list[str] | None = None
    sql_mode: SqlMode | None = None
    max_bytes: int | None = Field(default=None, gt=0)
    require_approval: bool = False

    @field_validator("path_under")
    @classmethod
    def _canonical_roots(cls, roots: list[str] | None) -> list[str] | None:
        if roots is None:
            return None
        if not roots:
            raise ValueError("path_under must list at least one root")
        for root in roots:
            if not root.startswith("/") or posixpath.normpath(root) != root:
                raise ValueError(f"path root {root!r} must be absolute and normalised")
        return roots

    @field_validator("domains", "recipient_domains")
    @classmethod
    def _valid_domains(cls, domains: list[str] | None) -> list[str] | None:
        if domains is None:
            return None
        if not domains:
            raise ValueError("domain list must not be empty")
        for d in domains:
            if d != d.lower() or not _DOMAIN_PATTERN.match(d):
                raise ValueError(f"invalid domain pattern {d!r} (lower-case, optional '*.' prefix)")
        return domains

    def set_constraints(self) -> set[str]:
        names = {
            name
            for name in ("path_under", "domains", "recipient_domains", "sql_mode", "max_bytes")
            if getattr(self, name) is not None
        }
        if self.require_approval:
            names.add("require_approval")
        return names


class PrincipalPolicy(_Strict):
    tools: dict[str, ToolRule] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _tools_match_catalog(self) -> PrincipalPolicy:
        for tool, rule in self.tools.items():
            spec = TOOLS.get(tool)
            if spec is None:
                raise ValueError(f"unknown tool {tool!r}; known tools: {sorted(TOOLS)}")
            used = rule.set_constraints()
            not_allowed = used - spec.allowed_constraints
            if not_allowed:
                raise ValueError(f"{tool}: constraints not applicable: {sorted(not_allowed)}")
            missing = spec.required_constraints - used
            if missing:
                raise ValueError(f"{tool}: mandatory constraints missing: {sorted(missing)}")
        return self


class UserPolicy(PrincipalPolicy):
    agents: list[str] = Field(
        default_factory=list, description="Agents permitted to act on behalf of this user."
    )


class Policy(_Strict):
    version: Literal[1]
    revision: str = Field(min_length=1, max_length=128)
    users: dict[str, UserPolicy] = Field(default_factory=dict)
    agents: dict[str, PrincipalPolicy] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _references_resolve(self) -> Policy:
        ident = re.compile(_IDENT)
        for name in [*self.users, *self.agents]:
            if not ident.match(name):
                raise ValueError(f"invalid principal name {name!r}")
        for user, up in self.users.items():
            for agent in up.agents:
                if agent not in self.agents:
                    raise ValueError(f"user {user!r} delegates to undefined agent {agent!r}")
        return self
