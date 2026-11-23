"""Canonical encoding, clocks, identifiers and request types.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

import math

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from ars.core import (
    TOP,
    ManualClock,
    Principal,
    SequentialIds,
    ToolCall,
    ToolOutput,
    canonical_json,
    sha256_hex,
)

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(),
    lambda children: st.lists(children) | st.dictionaries(st.text(), children),
    max_leaves=20,
)


@given(st.dictionaries(st.text(), json_values))
def test_canonical_json_is_independent_of_key_order(d: dict[str, object]) -> None:
    reversed_d = dict(reversed(list(d.items())))
    assert canonical_json(d) == canonical_json(reversed_d)


def test_canonical_json_is_compact_and_sorted() -> None:
    assert canonical_json({"b": 1, "a": [1, 2]}) == b'{"a":[1,2],"b":1}'


@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf])
def test_canonical_json_rejects_non_finite_numbers(bad: float) -> None:
    with pytest.raises(ValueError):
        canonical_json({"x": bad})


def test_sha256_hex_known_vector() -> None:
    assert sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_manual_clock_is_deterministic_and_monotonic() -> None:
    a, b = ManualClock(start_ns=100, step_ns=10), ManualClock(start_ns=100, step_ns=10)
    seq_a = [a.now_ns() for _ in range(5)]
    seq_b = [b.now_ns() for _ in range(5)]
    assert seq_a == seq_b == [100, 110, 120, 130, 140]
    with pytest.raises(ValueError):
        a.advance(-1)


def test_sequential_ids_are_deterministic() -> None:
    ids = SequentialIds()
    assert [ids.next_id("call") for _ in range(3)] == ["call_000001", "call_000002", "call_000003"]


def test_tool_call_is_immutable() -> None:
    call = ToolCall(
        call_id="c1",
        session_id="s1",
        principal=Principal(user_id="alice", agent_id="bot"),
        tool="read_file",
        args={"path": "/a"},
    )
    with pytest.raises(ValidationError):
        call.tool = "write_file"  # type: ignore[misc]


@pytest.mark.parametrize("bad_id", ["", " leading-space", "has space", "../etc", "x" * 200])
def test_identifiers_are_strictly_validated(bad_id: str) -> None:
    with pytest.raises(ValidationError):
        Principal(user_id=bad_id, agent_id="bot")


def test_tool_call_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        ToolCall.model_validate(
            {
                "call_id": "c1",
                "session_id": "s1",
                "principal": {"user_id": "alice", "agent_id": "bot"},
                "tool": "read_file",
                "args": {},
                "approved": True,  # an agent must not be able to smuggle extra fields
            }
        )


def test_unlabelled_tool_output_defaults_to_most_restrictive_label() -> None:
    assert ToolOutput(content="anything").label == TOP
