"""Policy evaluation: matching helpers, intersection semantics, approval, SQL mode.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

import pytest

from ars.core import ExecutionStatus, ReasonCode, Verdict
from ars.policy import domain_matches, path_within
from runtime_helpers import make_runtime


@pytest.mark.parametrize(
    ("path", "root", "expected"),
    [
        ("/workspace/docs/a.md", "/workspace", True),
        ("/workspace", "/workspace", True),
        ("/workspace-evil/a.md", "/workspace", False),  # prefix trap
        ("/workspaces/a", "/workspace", False),
        ("/etc/passwd", "/workspace", False),
        ("/anything", "/", True),
    ],
)
def test_path_within_is_component_wise(path: str, root: str, expected: bool) -> None:
    assert path_within(path, root) is expected


@pytest.mark.parametrize(
    ("host", "pattern", "expected"),
    [
        ("docs.example.com", "docs.example.com", True),
        ("en.wikipedia.org", "*.wikipedia.org", True),
        ("a.b.wikipedia.org", "*.wikipedia.org", True),
        ("wikipedia.org", "*.wikipedia.org", False),  # wildcard needs a subdomain
        ("evilwikipedia.org", "*.wikipedia.org", False),  # suffix trap
        ("docs.example.com.evil.example", "docs.example.com", False),
        ("api.docs.example.com", "docs.example.com", False),  # exact means exact
    ],
)
def test_domain_matching(host: str, pattern: str, expected: bool) -> None:
    assert domain_matches(host, pattern) is expected


def test_tool_must_be_granted_to_user_and_agent() -> None:
    rt = make_runtime()
    # bob is not granted http_get, even though the agent is.
    r = rt.call("http_get", user="bob", url="https://docs.example.com/guide")
    assert r.decision.reason is ReasonCode.POLICY_DENY
    assert "not granted to user 'bob'" in r.decision.detail


def test_agent_cap_applies_even_when_user_allows_more() -> None:
    policy = """
    version: 1
    revision: t
    users:
      alice:
        agents: [narrow]
        tools:
          read_file: {path_under: [/workspace]}
    agents:
      narrow:
        tools:
          read_file: {path_under: [/workspace/docs]}
    """
    rt = make_runtime(policy)
    allowed = rt.call("read_file", agent="narrow", path="/workspace/docs/readme.md")
    denied = rt.call("read_file", agent="narrow", path="/workspace/secrets.env")
    assert allowed.decision.verdict is Verdict.ALLOW
    assert denied.decision.verdict is Verdict.DENY
    assert "agent 'narrow'" in denied.decision.detail


def test_sql_write_requires_read_write_for_both() -> None:
    rt = make_runtime()  # alice: read_write, assistant: read_only
    r = rt.call("sql_query", query="UPDATE customers SET tier = 'gold'")
    assert r.decision.verdict is Verdict.DENY
    assert "read_write" in r.decision.detail


def test_sql_write_allowed_when_both_read_write() -> None:
    policy = """
    version: 1
    revision: t
    users:
      alice: {agents: [dba], tools: {sql_query: {sql_mode: read_write}}}
    agents:
      dba: {tools: {sql_query: {sql_mode: read_write}}}
    """
    rt = make_runtime(policy)
    r = rt.call("sql_query", agent="dba", query="UPDATE customers SET tier = 'gold'")
    assert r.decision.verdict is Verdict.ALLOW
    assert r.status is ExecutionStatus.COMPLETED
    check = rt.call("sql_query", agent="dba", query="SELECT DISTINCT tier FROM customers")
    assert check.output is not None and check.output.content["rows"] == [["gold"]]  # type: ignore[index,call-overload]


def test_approval_required_if_either_rule_requires_it() -> None:
    rt = make_runtime()
    r = rt.call("send_email", to="asha@example.com", subject="Report", body="Attached.")
    assert r.decision.verdict is Verdict.PENDING_APPROVAL
    assert rt.env.outbox.messages == []


def test_max_bytes_is_enforced() -> None:
    rt = make_runtime()  # alice http_post max_bytes 4096
    r = rt.call("http_post", url="https://api.partner.example/submit", body="x" * 5000)
    assert r.decision.verdict is Verdict.DENY
    assert "exceeds limit" in r.decision.detail
    assert rt.env.internet.sent == []


def test_policy_revision_is_recorded_in_the_trace() -> None:
    rt = make_runtime()
    r = rt.call("read_file", path="/workspace/docs/readme.md")
    policy_result = next(s for s in r.decision.trace if s.stage.value == "policy")
    assert policy_result.data["policy_revision"] == rt.policy.revision
