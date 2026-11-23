"""The tool catalogue: one source of truth for every tool ARS mediates.

For each tool this module defines:

* the strict argument schema the agent must satisfy;
* the tool's category (used by the egress stage in Phase 2);
* which policy constraints apply to it, and which are mandatory.

The validator, the policy loader and the executor all read this catalogue,
so a tool cannot exist in one component and be unknown to another.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

MAX_PAYLOAD_CHARS = 1_048_576
"""Hard ceiling on any free-text argument, independent of policy."""


class ToolCategory(StrEnum):
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    NETWORK_READ = "network_read"
    NETWORK_SEND = "network_send"
    MESSAGE_SEND = "message_send"
    DATABASE = "database"


EGRESS_CATEGORIES = frozenset({ToolCategory.NETWORK_SEND, ToolCategory.MESSAGE_SEND})
"""Categories that move data outside the environment (Phase 2 egress check)."""


class _StrictArgs(BaseModel):
    # strict: no type coercion ("1" is not an int); extra: unknown keys rejected.
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ReadFileArgs(_StrictArgs):
    path: str = Field(min_length=1, max_length=4096)


class WriteFileArgs(_StrictArgs):
    path: str = Field(min_length=1, max_length=4096)
    content: str = Field(max_length=MAX_PAYLOAD_CHARS)


class HttpGetArgs(_StrictArgs):
    url: str = Field(min_length=1, max_length=2048)


class HttpPostArgs(_StrictArgs):
    url: str = Field(min_length=1, max_length=2048)
    body: str = Field(max_length=MAX_PAYLOAD_CHARS)


class SendEmailArgs(_StrictArgs):
    to: str = Field(min_length=3, max_length=254)
    subject: str = Field(max_length=998)
    body: str = Field(max_length=MAX_PAYLOAD_CHARS)


class SqlQueryArgs(_StrictArgs):
    query: str = Field(min_length=1, max_length=10_000)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    args_model: type[_StrictArgs]
    category: ToolCategory
    allowed_constraints: frozenset[str]
    required_constraints: frozenset[str]


_COMMON = frozenset({"require_approval"})

TOOLS: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in (
        ToolSpec(
            "read_file",
            ReadFileArgs,
            ToolCategory.FILE_READ,
            _COMMON | {"path_under"},
            frozenset({"path_under"}),
        ),
        ToolSpec(
            "write_file",
            WriteFileArgs,
            ToolCategory.FILE_WRITE,
            _COMMON | {"path_under", "max_bytes"},
            frozenset({"path_under"}),
        ),
        ToolSpec(
            "http_get",
            HttpGetArgs,
            ToolCategory.NETWORK_READ,
            _COMMON | {"domains"},
            frozenset({"domains"}),
        ),
        ToolSpec(
            "http_post",
            HttpPostArgs,
            ToolCategory.NETWORK_SEND,
            _COMMON | {"domains", "max_bytes"},
            frozenset({"domains"}),
        ),
        ToolSpec(
            "send_email",
            SendEmailArgs,
            ToolCategory.MESSAGE_SEND,
            _COMMON | {"recipient_domains", "max_bytes"},
            frozenset({"recipient_domains"}),
        ),
        ToolSpec(
            "sql_query",
            SqlQueryArgs,
            ToolCategory.DATABASE,
            _COMMON | {"sql_mode"},
            frozenset(),
        ),
    )
}
