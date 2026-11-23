"""Security labels for information-flow control.

A label has two independent dimensions (see ADR-004):

* **Confidentiality** - how sensitive the data is. Joins upward:
  combining PUBLIC with SECRET data yields SECRET data.
* **Integrity** - how far the data can be trusted to carry instructions.
  Joins downward: combining TRUSTED with UNTRUSTED data yields UNTRUSTED data.

``join`` is the least upper bound in this lattice. It is what the session
ledger will apply whenever data from several sources mixes in the agent's
context.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from enum import IntEnum

from pydantic import BaseModel, ConfigDict


class Confidentiality(IntEnum):
    """Ordered sensitivity levels. Higher is more sensitive."""

    PUBLIC = 0
    INTERNAL = 1
    SECRET = 2


class Integrity(IntEnum):
    """Ordered trust levels. Higher is more trustworthy."""

    UNTRUSTED = 0
    TRUSTED = 1


class Label(BaseModel):
    """An immutable (confidentiality, integrity) pair."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    confidentiality: Confidentiality
    integrity: Integrity

    def join(self, other: Label) -> Label:
        """Least upper bound: max confidentiality, min integrity."""
        return Label(
            confidentiality=max(self.confidentiality, other.confidentiality),
            integrity=min(self.integrity, other.integrity),
        )

    def can_flow_to(self, other: Label) -> bool:
        """True if data labelled ``self`` may flow into a sink labelled ``other``.

        Data may move to an equally or more confidential sink, and to an
        equally or less trusted sink.
        """
        return self.confidentiality <= other.confidentiality and self.integrity >= other.integrity

    def __str__(self) -> str:
        return f"{self.confidentiality.name}/{self.integrity.name}"


BOTTOM = Label(confidentiality=Confidentiality.PUBLIC, integrity=Integrity.TRUSTED)
"""Least restrictive label: public, trusted data."""

TOP = Label(confidentiality=Confidentiality.SECRET, integrity=Integrity.UNTRUSTED)
"""Most restrictive label. Applied to any data whose origin is unknown."""
