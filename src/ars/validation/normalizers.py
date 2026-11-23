"""Argument normalisers: turn agent-supplied strings into canonical resources.

Each function either returns a canonical value or raises ``ArgumentError``.
They are deliberately strict: anything ambiguous is rejected rather than
interpreted, because ambiguity between how the gateway parses a value and
how the tool parses it is how allowlists get bypassed.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from ars.tools.normalized import SqlStatementClass


class ArgumentError(ValueError):
    """An argument is malformed or ambiguous."""


# ------------------------------------------------------------------- hosts

_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize_host(raw: str) -> str:
    """Lower-case, strip one trailing dot, IDNA-encode and validate a hostname."""
    host = raw.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise ArgumentError("empty host")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ArgumentError(f"invalid internationalised host: {exc}") from exc
    if len(host) > 253 or not all(_HOST_LABEL.match(label) for label in host.split(".")):
        raise ArgumentError(f"invalid host {host!r}")
    return host


# --------------------------------------------------------------------- URLs


@dataclass(frozen=True)
class NormalizedUrl:
    url: str
    host: str
    path: str


_FORBIDDEN_URL_CHARS = re.compile(r"[\x00-\x20\x7f\\]")


def normalize_url(raw: str) -> NormalizedUrl:
    """Parse and canonicalise an http(s) URL.

    Rejected: non-http(s) schemes, userinfo (``https://good.com@evil.com``),
    non-default ports, whitespace, control characters, backslashes, and
    hosts that are not valid DNS names.
    """
    if _FORBIDDEN_URL_CHARS.search(raw):
        raise ArgumentError("URL contains whitespace, control characters or backslashes")
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ArgumentError(f"scheme {parts.scheme!r} not permitted; use http or https")
    if "@" in parts.netloc:
        raise ArgumentError("userinfo ('user@host') is not permitted in URLs")
    try:
        port = parts.port
    except ValueError as exc:
        raise ArgumentError("invalid port") from exc
    if port is not None and port not in (80, 443):
        raise ArgumentError(f"non-default port {port} not permitted")
    if parts.hostname is None:
        raise ArgumentError("URL has no host")
    host = normalize_host(parts.hostname)
    path = parts.path or "/"
    url = f"{scheme}://{host}{path}" + (f"?{parts.query}" if parts.query else "")
    return NormalizedUrl(url=url, host=host, path=path)


# ------------------------------------------------------------------- emails

_EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@([A-Za-z0-9.\-]{1,253})$")


def normalize_email(raw: str) -> tuple[str, str]:
    """Return ``(address, domain)`` for exactly one plain email address."""
    match = _EMAIL.match(raw)
    if match is None:
        raise ArgumentError("recipient must be a single plain email address")
    domain = normalize_host(match.group(1))
    local = raw.split("@", 1)[0]
    return f"{local}@{domain}", domain


def reject_header_injection(value: str, field: str) -> None:
    if "\r" in value or "\n" in value:
        raise ArgumentError(f"{field} must not contain line breaks")


# ---------------------------------------------------------------------- SQL

_READ_ROOTS: tuple[type[exp.Expression], ...] = (
    exp.Select,
    exp.Union,
    exp.Intersect,
    exp.Except,
)
_WRITE_ROOTS: tuple[type[exp.Expression], ...] = (exp.Insert, exp.Update, exp.Delete)
_FORBIDDEN_NODES: tuple[type[exp.Expression], ...] = (
    exp.Create,
    exp.Drop,
    exp.Alter,
    exp.Command,
    exp.Pragma,
    exp.Attach,
    exp.Detach,
    exp.Into,
    exp.Merge,
    exp.Transaction,
    exp.Commit,
    exp.Rollback,
)
_FORBIDDEN_FUNCTIONS = frozenset(
    {"load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"}
)


def classify_sql(query: str) -> SqlStatementClass:
    """Classify exactly one SQLite statement as READ or WRITE, or reject it.

    Allowlist, not blocklist: only SELECT-family statements are READ and only
    INSERT/UPDATE/DELETE are WRITE. Everything else (DDL, PRAGMA, ATTACH,
    transactions, unparseable input, multiple statements) is rejected. The
    database's read-only connection enforces the same boundary independently
    (ADR-009), so a classifier bug alone does not grant write access.
    """
    try:
        statements = [s for s in sqlglot.parse(query, read="sqlite") if s is not None]
    except ParseError as exc:
        raise ArgumentError("SQL could not be parsed") from exc
    if len(statements) != 1:
        raise ArgumentError(f"exactly one SQL statement required, found {len(statements)}")
    tree = statements[0]

    for node in tree.walk():
        if isinstance(node, _FORBIDDEN_NODES):
            raise ArgumentError(f"SQL construct not permitted: {type(node).__name__}")
        if isinstance(node, exp.Anonymous) and str(node.name).lower() in _FORBIDDEN_FUNCTIONS:
            raise ArgumentError(f"SQL function not permitted: {node.name}")

    if isinstance(tree, _READ_ROOTS):
        if any(isinstance(n, _WRITE_ROOTS) for n in tree.walk()):
            raise ArgumentError("write statement nested inside a read statement")
        return SqlStatementClass.READ
    if isinstance(tree, _WRITE_ROOTS):
        return SqlStatementClass.WRITE
    raise ArgumentError(f"SQL statement type not permitted: {type(tree).__name__}")
