"""Lattice laws for security labels.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from hypothesis import given
from hypothesis import strategies as st

from ars.core import BOTTOM, TOP, Confidentiality, Integrity, Label

labels = st.builds(
    Label,
    confidentiality=st.sampled_from(Confidentiality),
    integrity=st.sampled_from(Integrity),
)


@given(labels, labels)
def test_join_is_commutative(a: Label, b: Label) -> None:
    assert a.join(b) == b.join(a)


@given(labels, labels, labels)
def test_join_is_associative(a: Label, b: Label, c: Label) -> None:
    assert a.join(b).join(c) == a.join(b.join(c))


@given(labels)
def test_join_is_idempotent(a: Label) -> None:
    assert a.join(a) == a


@given(labels)
def test_bottom_is_identity_and_top_absorbs(a: Label) -> None:
    assert a.join(BOTTOM) == a
    assert a.join(TOP) == TOP


@given(labels, labels)
def test_join_is_an_upper_bound(a: Label, b: Label) -> None:
    j = a.join(b)
    assert a.can_flow_to(j)
    assert b.can_flow_to(j)


def test_secret_cannot_flow_to_public_sink() -> None:
    secret = Label(confidentiality=Confidentiality.SECRET, integrity=Integrity.TRUSTED)
    public_sink = Label(confidentiality=Confidentiality.PUBLIC, integrity=Integrity.UNTRUSTED)
    assert not secret.can_flow_to(public_sink)


def test_untrusted_cannot_flow_to_trusted_sink() -> None:
    untrusted = Label(confidentiality=Confidentiality.PUBLIC, integrity=Integrity.UNTRUSTED)
    trusted_sink = Label(confidentiality=Confidentiality.SECRET, integrity=Integrity.TRUSTED)
    assert not untrusted.can_flow_to(trusted_sink)


def test_mixing_trusted_secret_with_untrusted_public_yields_top() -> None:
    a = Label(confidentiality=Confidentiality.SECRET, integrity=Integrity.TRUSTED)
    b = Label(confidentiality=Confidentiality.PUBLIC, integrity=Integrity.UNTRUSTED)
    assert a.join(b) == TOP
