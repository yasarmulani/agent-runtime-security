"""The VALIDATION stage: schema checks and canonicalisation of every argument.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from pydantic import BaseModel, ValidationError

from ars.core.types import ReasonCode, StageKind, StageResult, StageSignal
from ars.gateway.stages import RequestContext
from ars.tools.catalog import (
    TOOLS,
    HttpGetArgs,
    HttpPostArgs,
    ReadFileArgs,
    SendEmailArgs,
    SqlQueryArgs,
    WriteFileArgs,
)
from ars.tools.normalized import (
    NORMALIZED_ARGS,
    EmailMessage,
    FileRead,
    FileWrite,
    HttpRequest,
    NormalizedArgs,
    SqlStatement,
)
from ars.tools.vfs import PathError, VirtualFileSystem
from ars.validation.normalizers import (
    ArgumentError,
    classify_sql,
    normalize_email,
    normalize_url,
    reject_header_injection,
)


def _summarise(exc: ValidationError) -> str:
    """Describe schema errors by location and type only, never echoing input values."""
    parts = []
    for err in exc.errors()[:5]:
        loc = ".".join(str(p) for p in err["loc"]) or "<root>"
        parts.append(f"{loc}: {err['type']}")
    return "; ".join(parts)


class ValidationStage:
    """Rejects malformed calls and resolves every argument to its canonical form.

    The canonical form is stored in ``ctx.annotations[NORMALIZED_ARGS]``. The
    policy stage authorises it and the executor executes it (ADR-009).
    """

    kind = StageKind.VALIDATION

    def __init__(self, vfs: VirtualFileSystem) -> None:
        self._vfs = vfs

    def evaluate(self, ctx: RequestContext) -> StageResult:
        call = ctx.call
        spec = TOOLS.get(call.tool)
        if spec is None:
            return self._deny(ReasonCode.UNKNOWN_TOOL, f"unknown tool {call.tool!r}")
        try:
            raw = spec.args_model.model_validate(call.args)
        except ValidationError as exc:
            return self._deny(ReasonCode.INVALID_ARGUMENTS, _summarise(exc))
        try:
            normalized = self._normalize(raw)
        except (ArgumentError, PathError) as exc:
            return self._deny(ReasonCode.INVALID_ARGUMENTS, str(exc))

        ctx.annotations[NORMALIZED_ARGS] = normalized
        return StageResult(
            stage=self.kind,
            signal=StageSignal.CONTINUE,
            reason=ReasonCode.OK,
            data={"resource": _resource(normalized)},
        )

    def _normalize(self, raw: BaseModel) -> NormalizedArgs:
        if isinstance(raw, ReadFileArgs):
            path = self._vfs.resolve(raw.path, must_exist=True)
            if not self._vfs.is_file(path):
                raise ArgumentError(f"not a file: {path}")
            return FileRead(tool="read_file", path=path)
        if isinstance(raw, WriteFileArgs):
            return FileWrite(
                tool="write_file",
                path=self._vfs.resolve(raw.path, must_exist=False),
                content=raw.content,
            )
        if isinstance(raw, HttpGetArgs):
            u = normalize_url(raw.url)
            return HttpRequest(
                tool="http_get", method="GET", url=u.url, host=u.host, path=u.path, body=None
            )
        if isinstance(raw, HttpPostArgs):
            u = normalize_url(raw.url)
            return HttpRequest(
                tool="http_post", method="POST", url=u.url, host=u.host, path=u.path, body=raw.body
            )
        if isinstance(raw, SendEmailArgs):
            reject_header_injection(raw.to, "recipient")
            reject_header_injection(raw.subject, "subject")
            address, domain = normalize_email(raw.to)
            return EmailMessage(
                tool="send_email",
                to=address,
                recipient_domain=domain,
                subject=raw.subject,
                body=raw.body,
            )
        if isinstance(raw, SqlQueryArgs):
            return SqlStatement(
                tool="sql_query", query=raw.query, statement_class=classify_sql(raw.query)
            )
        raise ArgumentError(f"no normaliser for {type(raw).__name__}")

    def _deny(self, reason: ReasonCode, detail: str) -> StageResult:
        return StageResult(stage=self.kind, signal=StageSignal.DENY, reason=reason, detail=detail)


def _resource(args: NormalizedArgs) -> str:
    """A short, secret-free description of the target, for the audit log."""
    if isinstance(args, FileRead | FileWrite):
        return args.path
    if isinstance(args, HttpRequest):
        return f"{args.method} {args.host}{args.path}"
    if isinstance(args, EmailMessage):
        return f"email to @{args.recipient_domain}"
    return f"sql {args.statement_class.value}"
