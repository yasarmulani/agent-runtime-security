"""Normalised tool arguments: what will actually execute.

The validation stage turns raw agent arguments into one of these objects and
stores it in ``RequestContext.annotations[NORMALIZED_ARGS]``. The policy
stage authorises *this* object and the executor executes *this* object, so
the resource that is checked is the resource that is used (ADR-009).

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

NORMALIZED_ARGS = "ars.normalized_args"
"""Annotation key under which the validation stage stores normalised args."""

EFFECTIVE_SQL_MODE = "ars.effective_sql_mode"
"""Annotation key under which the policy stage stores the effective SQL mode."""


class SqlStatementClass(StrEnum):
    READ = "read"
    WRITE = "write"


@dataclass(frozen=True)
class FileRead:
    tool: Literal["read_file"]
    path: str  # canonical, symlinks resolved


@dataclass(frozen=True)
class FileWrite:
    tool: Literal["write_file"]
    path: str  # canonical, symlinks resolved
    content: str


@dataclass(frozen=True)
class HttpRequest:
    tool: Literal["http_get", "http_post"]
    method: Literal["GET", "POST"]
    url: str  # normalised: lower-case scheme and host, no userinfo, no fragment
    host: str  # lower-case, IDNA-encoded, no trailing dot
    path: str
    body: str | None


@dataclass(frozen=True)
class EmailMessage:
    tool: Literal["send_email"]
    to: str
    recipient_domain: str
    subject: str
    body: str


@dataclass(frozen=True)
class SqlStatement:
    tool: Literal["sql_query"]
    query: str
    statement_class: SqlStatementClass


NormalizedArgs = FileRead | FileWrite | HttpRequest | EmailMessage | SqlStatement


def payload_size(args: NormalizedArgs) -> int:
    """UTF-8 size in bytes of the free-text payload a call carries."""
    if isinstance(args, FileWrite):
        return len(args.content.encode("utf-8"))
    if isinstance(args, HttpRequest):
        return len((args.body or "").encode("utf-8"))
    if isinstance(args, EmailMessage):
        return len((args.subject + args.body).encode("utf-8"))
    return 0
