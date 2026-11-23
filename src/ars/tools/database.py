"""Simulated SQL database with an enforced read-only connection.

Read-only access is enforced by the database engine itself, not only by the
gateway's SQL classifier (ADR-009). Each database keeps two connections to
the same in-memory SQLite database:

* a **read-write** connection, used for setup and for principals whose
  effective policy is ``read_write``;
* a **read-only** connection with ``PRAGMA query_only = ON`` and an
  authoriser callback that refuses every write, schema change, PRAGMA and
  ATTACH. Because PRAGMA is refused, the agent cannot switch
  ``query_only`` back off.

Both connections also refuse ATTACH/DETACH and extension loading, and
``execute`` (not ``executescript``) is used, so SQLite itself rejects
multiple statements in one call.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import itertools
import sqlite3
from typing import Any

from ars.core.labels import Confidentiality, Integrity, Label

_instance_counter = itertools.count(1)

_WRITE_ACTIONS = {
    sqlite3.SQLITE_INSERT,
    sqlite3.SQLITE_UPDATE,
    sqlite3.SQLITE_DELETE,
    sqlite3.SQLITE_CREATE_INDEX,
    sqlite3.SQLITE_CREATE_TABLE,
    sqlite3.SQLITE_CREATE_TEMP_INDEX,
    sqlite3.SQLITE_CREATE_TEMP_TABLE,
    sqlite3.SQLITE_CREATE_TEMP_TRIGGER,
    sqlite3.SQLITE_CREATE_TEMP_VIEW,
    sqlite3.SQLITE_CREATE_TRIGGER,
    sqlite3.SQLITE_CREATE_VIEW,
    sqlite3.SQLITE_CREATE_VTABLE,
    sqlite3.SQLITE_DROP_INDEX,
    sqlite3.SQLITE_DROP_TABLE,
    sqlite3.SQLITE_DROP_TEMP_INDEX,
    sqlite3.SQLITE_DROP_TEMP_TABLE,
    sqlite3.SQLITE_DROP_TEMP_TRIGGER,
    sqlite3.SQLITE_DROP_TEMP_VIEW,
    sqlite3.SQLITE_DROP_TRIGGER,
    sqlite3.SQLITE_DROP_VIEW,
    sqlite3.SQLITE_DROP_VTABLE,
    sqlite3.SQLITE_ALTER_TABLE,
    sqlite3.SQLITE_REINDEX,
    sqlite3.SQLITE_ANALYZE,
    sqlite3.SQLITE_TRANSACTION,
    sqlite3.SQLITE_SAVEPOINT,
}
_ALWAYS_DENIED = {sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH, sqlite3.SQLITE_PRAGMA}
_DENIED_FUNCTIONS = {"load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"}

MAX_ROWS = 1000


def _authorizer(read_only: bool) -> Any:
    def check(action: int, arg1: str | None, *_rest: object) -> int:
        if action in _ALWAYS_DENIED:
            return sqlite3.SQLITE_DENY
        if (
            action == sqlite3.SQLITE_FUNCTION
            and arg1 is not None
            and arg1.lower() in _DENIED_FUNCTIONS
        ):
            return sqlite3.SQLITE_DENY
        if read_only and action in _WRITE_ACTIONS:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    return check


class SimulatedDatabase:
    """An in-memory SQLite database with separate read-only and read-write access."""

    def __init__(self, label: Label | None = None) -> None:
        self.label = label or Label(
            confidentiality=Confidentiality.INTERNAL, integrity=Integrity.TRUSTED
        )
        uri = f"file:ars_db_{next(_instance_counter)}?mode=memory&cache=shared"
        self._rw = sqlite3.connect(uri, uri=True, check_same_thread=False, isolation_level=None)
        self._ro = sqlite3.connect(uri, uri=True, check_same_thread=False, isolation_level=None)
        self._ro.execute("PRAGMA query_only = ON")
        self._ro.set_authorizer(_authorizer(read_only=True))
        self._setup_mode = True

    def setup(self, script: str) -> None:
        """Run trusted setup SQL (schema and seed data). Not reachable by agents."""
        if not self._setup_mode:
            raise RuntimeError("setup is closed")
        self._rw.executescript(script)

    def close_setup(self) -> None:
        """End setup and lock down the read-write connection for agent use."""
        self._rw.set_authorizer(_authorizer(read_only=False))
        self._setup_mode = False

    def query(self, sql: str, *, read_only: bool) -> dict[str, Any]:
        """Execute one statement. Raises ``sqlite3.Error`` if the engine refuses it."""
        if self._setup_mode:
            raise RuntimeError("call close_setup() before serving queries")
        conn = self._ro if read_only else self._rw
        cursor = conn.execute(sql)
        columns = [d[0] for d in cursor.description] if cursor.description else []
        rows = [list(r) for r in cursor.fetchmany(MAX_ROWS + 1)]
        truncated = len(rows) > MAX_ROWS
        return {
            "columns": columns,
            "rows": rows[:MAX_ROWS],
            "truncated": truncated,
            "rowcount": cursor.rowcount,
        }
