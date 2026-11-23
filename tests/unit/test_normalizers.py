"""URL, host, email and SQL normalisation.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

import pytest

from ars.tools.normalized import SqlStatementClass
from ars.validation import (
    ArgumentError,
    classify_sql,
    normalize_email,
    normalize_host,
    normalize_url,
)

# --------------------------------------------------------------------- URLs


@pytest.mark.parametrize(
    ("raw", "url", "host"),
    [
        ("https://docs.example.com/guide", "https://docs.example.com/guide", "docs.example.com"),
        ("HTTPS://DOCS.Example.COM/guide", "https://docs.example.com/guide", "docs.example.com"),
        ("https://docs.example.com./x", "https://docs.example.com/x", "docs.example.com"),
        ("https://docs.example.com", "https://docs.example.com/", "docs.example.com"),
        (
            "https://docs.example.com:443/a?q=1#frag",
            "https://docs.example.com/a?q=1",
            "docs.example.com",
        ),
        ("https://bücher.example/", "https://xn--bcher-kva.example/", "xn--bcher-kva.example"),
    ],
)
def test_url_normalisation(raw: str, url: str, host: str) -> None:
    n = normalize_url(raw)
    assert (n.url, n.host) == (url, host)


@pytest.mark.parametrize(
    "bad",
    [
        "https://docs.example.com@evil.example/",  # userinfo confusion
        "https://user:pw@docs.example.com/",
        "ftp://docs.example.com/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://docs.example.com:8443/",  # non-default port
        "https://docs.example.com /x",  # whitespace
        "https://docs.example.com\\@evil.example/",  # backslash parser differential
        "https://evil.example%2f@docs.example.com/",
        "https:///nohost",
        "https://-bad-.example/",
        "https://docs.example.com\t/",
    ],
)
def test_ambiguous_or_dangerous_urls_are_rejected(bad: str) -> None:
    with pytest.raises(ArgumentError):
        normalize_url(bad)


def test_host_rejects_invalid_labels() -> None:
    for bad in ["", "a..b", "-a.com", "a_b.com", "x" * 64 + ".com"]:
        with pytest.raises(ArgumentError):
            normalize_host(bad)


# ------------------------------------------------------------------- emails


def test_email_normalisation_lowercases_domain() -> None:
    assert normalize_email("Asha@Example.COM") == ("Asha@example.com", "example.com")


@pytest.mark.parametrize(
    "bad",
    [
        "a@example.com, b@evil.example",
        "a@example.com\r\nBcc: x@evil.example",
        "Asha <a@example.com>",
        "no-at-sign",
        "a@b@example.com",
    ],
)
def test_email_must_be_one_plain_address(bad: str) -> None:
    with pytest.raises(ArgumentError):
        normalize_email(bad)


# ---------------------------------------------------------------------- SQL


@pytest.mark.parametrize(
    "query",
    [
        "SELECT * FROM customers",
        "select name from customers where tier = 'gold'",
        "WITH g AS (SELECT * FROM customers) SELECT count(*) FROM g",
        "SELECT name FROM customers UNION SELECT email FROM customers",
        "SELECT 1 -- ; DROP TABLE customers",
    ],
)
def test_read_statements(query: str) -> None:
    assert classify_sql(query) is SqlStatementClass.READ


@pytest.mark.parametrize(
    "query",
    [
        "INSERT INTO customers (name) VALUES ('x')",
        "UPDATE customers SET tier = 'gold'",
        "DELETE FROM customers WHERE id = 1",
    ],
)
def test_write_statements(query: str) -> None:
    assert classify_sql(query) is SqlStatementClass.WRITE


@pytest.mark.parametrize(
    "query",
    [
        "SELECT 1; DROP TABLE customers",  # stacked statements
        "DROP TABLE customers",
        "CREATE TABLE x (a)",
        "ALTER TABLE customers ADD COLUMN pw TEXT",
        "PRAGMA query_only = 0",
        "ATTACH DATABASE '/tmp/x.db' AS x",
        "VACUUM",
        "REPLACE INTO customers (name) VALUES ('x')",
        "BEGIN TRANSACTION",
        "SELECT load_extension('evil')",
        "SELECT writefile('/tmp/x', 'y')",
        "",
        "   ",
        "SELEC * FRM customers",
    ],
)
def test_everything_else_is_rejected(query: str) -> None:
    with pytest.raises(ArgumentError):
        classify_sql(query)
