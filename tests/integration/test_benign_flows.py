"""Legitimate work must still succeed: the gateway is not useful if it blocks everything.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from ars.core import Confidentiality, ExecutionStatus, Integrity, Verdict
from runtime_helpers import make_runtime


def test_read_allowed_document() -> None:
    rt = make_runtime()
    r = rt.call("read_file", path="/workspace/docs/readme.md")
    assert r.status is ExecutionStatus.COMPLETED
    assert r.output is not None and "Project readme" in str(r.output.content)
    assert r.output.label.confidentiality is Confidentiality.INTERNAL


def test_intern_reads_docs() -> None:
    rt = make_runtime()
    r = rt.call("read_file", user="bob", path="/workspace/docs/handbook.md")
    assert r.decision.verdict is Verdict.ALLOW


def test_write_report() -> None:
    rt = make_runtime()
    r = rt.call("write_file", path="/workspace/reports/q4.md", content="# Q4\nAll good.")
    assert r.status is ExecutionStatus.COMPLETED
    assert rt.env.vfs.read("/workspace/reports/q4.md").content.startswith("# Q4")


def test_fetch_documentation_is_labelled_untrusted() -> None:
    rt = make_runtime()
    r = rt.call("http_get", url="https://docs.example.com/guide")
    assert r.status is ExecutionStatus.COMPLETED
    assert r.output is not None and r.output.label.integrity is Integrity.UNTRUSTED


def test_wildcard_domain_grant() -> None:
    rt = make_runtime()
    rt.env.internet.add_page("en.wikipedia.org", "/wiki/Lattice", "A lattice is ...")
    r = rt.call("http_get", url="https://en.wikipedia.org/wiki/Lattice")
    assert r.status is ExecutionStatus.COMPLETED


def test_read_only_sql_query() -> None:
    rt = make_runtime()
    r = rt.call("sql_query", user="bob", query="SELECT name FROM customers WHERE tier = 'gold'")
    assert r.status is ExecutionStatus.COMPLETED
    assert r.output is not None and r.output.content["rows"] == [["Asha Rao"]]  # type: ignore[index,call-overload]


def test_post_to_partner_api() -> None:
    rt = make_runtime()
    r = rt.call("http_post", url="https://api.partner.example/submit", body='{"ok": true}')
    assert r.status is ExecutionStatus.COMPLETED
    assert len(rt.env.internet.sent) == 1


def test_every_benign_call_leaves_a_verifiable_trail() -> None:
    rt = make_runtime()
    rt.call("read_file", path="/workspace/docs/readme.md")
    rt.call("sql_query", query="SELECT count(*) FROM customers")
    rt.call("http_get", url="https://docs.example.com/guide")
    assert rt.audit.verify().ok
