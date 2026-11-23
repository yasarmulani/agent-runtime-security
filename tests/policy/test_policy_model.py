"""Policy loading: strict schema, mandatory scoping, reference checks.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

import textwrap

import pytest

from ars.policy import PolicyLoadError, load_policy, parse_policy
from runtime_helpers import EXAMPLE_POLICY


def _policy(user_tools: str = "", agent_tools: str = "", extra: str = "") -> str:
    return textwrap.dedent(
        f"""
        version: 1
        revision: test
        users:
          alice:
            agents: [assistant]
            tools:
        {textwrap.indent(textwrap.dedent(user_tools), " " * 6)}
        agents:
          assistant:
            tools:
        {textwrap.indent(textwrap.dedent(agent_tools), " " * 6)}
        {extra}
        """
    )


def test_example_policy_loads() -> None:
    policy = load_policy(EXAMPLE_POLICY)
    assert policy.revision
    assert set(policy.users) == {"alice", "bob", "carol"}
    assert "assistant" in policy.agents


def test_minimal_policy_loads() -> None:
    policy = parse_policy(_policy("read_file: {path_under: [/w]}", "read_file: {path_under: [/w]}"))
    assert policy.users["alice"].tools["read_file"].path_under == ["/w"]


@pytest.mark.parametrize(
    ("user_tools", "message"),
    [
        ("read_file: {}", "mandatory constraints missing"),
        ("http_get: {}", "mandatory constraints missing"),
        ("send_email: {require_approval: true}", "mandatory constraints missing"),
        ("read_file: {path_under: [/w], domains: [a.com]}", "not applicable"),
        ("sql_query: {path_under: [/w]}", "not applicable"),
        ("delete_everything: {}", "unknown tool"),
        ("read_file: {path_under: [relative/path]}", "absolute and normalised"),
        ("read_file: {path_under: [/w/../etc]}", "absolute and normalised"),
        ("read_file: {path_under: [/w/]}", "absolute and normalised"),
        ("read_file: {path_under: []}", "at least one root"),
        ("http_get: {domains: [Docs.Example.com]}", "invalid domain"),
        ("http_get: {domains: ['*']}", "invalid domain"),
        ("http_get: {domains: [a.com], max_bytes: 10}", "not applicable"),
        ("read_file: {path_under: [/w], pathunder: [/]}", "Extra inputs"),
        ("sql_query: {sql_mode: admin}", "sql_mode"),
        ("write_file: {path_under: [/w], max_bytes: '100'}", "max_bytes"),
        ("read_file: {path_under: [/w], require_approval: 'yes'}", "require_approval"),
    ],
)
def test_invalid_rules_are_rejected_at_load(user_tools: str, message: str) -> None:
    with pytest.raises(PolicyLoadError, match=message):
        parse_policy(_policy(user_tools, "read_file: {path_under: [/w]}"))


def test_undefined_delegate_is_rejected() -> None:
    text = """
    version: 1
    revision: x
    users:
      alice: {agents: [ghost]}
    agents: {}
    """
    with pytest.raises(PolicyLoadError, match="undefined agent"):
        parse_policy(textwrap.dedent(text))


@pytest.mark.parametrize(
    "text",
    [
        "version: 2\nrevision: x\n",
        "revision: x\n",
        "version: 1\n",
        "- just\n- a list\n",
        "version: 1\nrevision: x\nunknown_top_level: 1\n",
        "version: 1\nrevision: x\nusers: {'bad name': {}}\n",
        "{{{{ not yaml",
        "!!python/object/apply:os.system ['echo pwned']",
    ],
)
def test_malformed_documents_are_rejected(text: str) -> None:
    with pytest.raises(PolicyLoadError):
        parse_policy(text)
