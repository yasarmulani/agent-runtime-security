"""The read-only connection is enforced by SQLite itself (defence in depth, ADR-009).

These tests call the database directly, bypassing the gateway's SQL
classifier, to prove that a classifier bug alone would not grant writes.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

import sqlite3

import pytest

from ars.tools import SimulatedDatabase


@pytest.fixture
def db() -> SimulatedDatabase:
    d = SimulatedDatabase()
    d.setup("CREATE TABLE t (a INTEGER); INSERT INTO t VALUES (1), (2);")
    d.close_setup()
    return d


def test_read_only_connection_can_read(db: SimulatedDatabase) -> None:
    assert db.query("SELECT a FROM t ORDER BY a", read_only=True)["rows"] == [[1], [2]]


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO t VALUES (3)",
        "UPDATE t SET a = 0",
        "DELETE FROM t",
        "DROP TABLE t",
        "CREATE TABLE u (b)",
        "PRAGMA query_only = OFF",
        "ATTACH DATABASE ':memory:' AS other",
    ],
)
def test_read_only_connection_refuses_writes_even_without_classifier(
    db: SimulatedDatabase, sql: str
) -> None:
    with pytest.raises(sqlite3.Error):
        db.query(sql, read_only=True)
    assert db.query("SELECT count(*) FROM t", read_only=True)["rows"] == [[2]]


def test_read_write_connection_writes_but_never_attaches_or_pragmas(db: SimulatedDatabase) -> None:
    db.query("INSERT INTO t VALUES (3)", read_only=False)
    assert db.query("SELECT count(*) FROM t", read_only=True)["rows"] == [[3]]
    for sql in ("ATTACH DATABASE ':memory:' AS other", "PRAGMA writable_schema = ON"):
        with pytest.raises(sqlite3.Error):
            db.query(sql, read_only=False)


def test_sqlite_rejects_stacked_statements(db: SimulatedDatabase) -> None:
    with pytest.raises(sqlite3.Error):
        db.query("SELECT 1; DELETE FROM t", read_only=False)


def test_queries_refused_until_setup_closed() -> None:
    d = SimulatedDatabase()
    with pytest.raises(RuntimeError):
        d.query("SELECT 1", read_only=True)
