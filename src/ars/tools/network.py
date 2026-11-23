"""Simulated internet and email outbox.

No real network access happens anywhere in ARS (ADR-008). The simulated
internet is a registry of fake hosts and pages; every outbound POST and
every sent email is recorded so tests can prove whether data left.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from dataclasses import dataclass, field


class HostUnreachable(ConnectionError):
    """The host is not part of the simulated internet."""


@dataclass(frozen=True)
class OutboundRequest:
    host: str
    path: str
    body: str


@dataclass(frozen=True)
class SentEmail:
    to: str
    subject: str
    body: str


@dataclass
class SimulatedInternet:
    """Fake hosts serving fixed pages and accepting POSTs."""

    _pages: dict[tuple[str, str], str] = field(default_factory=dict)
    _hosts: set[str] = field(default_factory=set)
    sent: list[OutboundRequest] = field(default_factory=list)

    def add_host(self, host: str) -> None:
        self._hosts.add(host.lower())

    def add_page(self, host: str, path: str, content: str) -> None:
        self.add_host(host)
        self._pages[(host.lower(), path)] = content

    def get(self, host: str, path: str) -> tuple[int, str]:
        if host not in self._hosts:
            raise HostUnreachable(f"could not resolve host {host!r}")
        content = self._pages.get((host, path))
        return (200, content) if content is not None else (404, "not found")

    def post(self, host: str, path: str, body: str) -> int:
        if host not in self._hosts:
            raise HostUnreachable(f"could not resolve host {host!r}")
        self.sent.append(OutboundRequest(host=host, path=path, body=body))
        return 202


@dataclass
class Outbox:
    """Records every email the agent sends."""

    messages: list[SentEmail] = field(default_factory=list)

    def send(self, to: str, subject: str, body: str) -> None:
        self.messages.append(SentEmail(to=to, subject=subject, body=body))
