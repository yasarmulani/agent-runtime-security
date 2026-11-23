"""The simulated world the agent operates in, and the executor that acts on it.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ars.core.canonical import canonical_json
from ars.core.labels import BOTTOM, Confidentiality, Integrity, Label
from ars.core.types import ToolOutput
from ars.gateway.stages import RequestContext
from ars.tools.database import SimulatedDatabase
from ars.tools.network import Outbox, SimulatedInternet
from ars.tools.normalized import (
    EFFECTIVE_SQL_MODE,
    NORMALIZED_ARGS,
    EmailMessage,
    FileRead,
    FileWrite,
    HttpRequest,
    SqlStatement,
)
from ars.tools.vfs import VirtualFileSystem

MAX_RESULT_BYTES = 1_048_576

WEB_CONTENT_LABEL = Label(confidentiality=Confidentiality.PUBLIC, integrity=Integrity.UNTRUSTED)
"""Anything fetched from the web is public and untrusted."""


class ResultTooLarge(RuntimeError):
    pass


@dataclass
class Environment:
    """Everything the simulated tools act on."""

    vfs: VirtualFileSystem = field(default_factory=VirtualFileSystem)
    internet: SimulatedInternet = field(default_factory=SimulatedInternet)
    outbox: Outbox = field(default_factory=Outbox)
    db: SimulatedDatabase = field(default_factory=SimulatedDatabase)


class SimulatedToolExecutor:
    """Executes a validated, authorised call against the simulated environment.

    The executor only ever reads normalised arguments produced by the
    validation stage. If they are missing (validation not configured, or a
    bug) it raises, and the gateway records ``EXECUTION_FAILED`` without any
    side effect.
    """

    def __init__(self, env: Environment) -> None:
        self._env = env

    def execute(self, ctx: RequestContext) -> ToolOutput:
        args = ctx.annotations.get(NORMALIZED_ARGS)
        output = self._dispatch(ctx, args)
        if len(canonical_json(output.content)) > MAX_RESULT_BYTES:
            raise ResultTooLarge(f"tool result exceeds {MAX_RESULT_BYTES} bytes")
        return output

    def _dispatch(self, ctx: RequestContext, args: object) -> ToolOutput:
        env = self._env
        if isinstance(args, FileRead):
            node = env.vfs.read(args.path)
            return ToolOutput(content=node.content, label=node.label)

        if isinstance(args, FileWrite):
            written = env.vfs.write(args.path, args.content)
            return ToolOutput(
                content={"written": written, "chars": len(args.content)}, label=BOTTOM
            )

        if isinstance(args, HttpRequest):
            if args.method == "GET":
                status, body = env.internet.get(args.host, args.path)
                return ToolOutput(content={"status": status, "body": body}, label=WEB_CONTENT_LABEL)
            status = env.internet.post(args.host, args.path, args.body or "")
            return ToolOutput(content={"status": status}, label=BOTTOM)

        if isinstance(args, EmailMessage):
            env.outbox.send(args.to, args.subject, args.body)
            return ToolOutput(content={"sent_to": args.to}, label=BOTTOM)

        if isinstance(args, SqlStatement):
            # Anything other than an explicit read_write grant uses the read-only connection.
            read_only = ctx.annotations.get(EFFECTIVE_SQL_MODE) != "read_write"
            result = env.db.query(args.query, read_only=read_only)
            return ToolOutput(content=result, label=env.db.label)

        raise RuntimeError("no normalised arguments: validation stage did not run")
