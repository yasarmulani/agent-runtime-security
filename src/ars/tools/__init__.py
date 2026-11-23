"""Simulated tools (ADR-008): virtual filesystem, internet, outbox and database.

Agent Runtime Security (ARS)
Developed by: Yasar Mulani
SPDX-License-Identifier: Apache-2.0
"""

from ars.tools.catalog import EGRESS_CATEGORIES, TOOLS, ToolCategory, ToolSpec
from ars.tools.database import SimulatedDatabase
from ars.tools.environment import Environment, SimulatedToolExecutor
from ars.tools.network import HostUnreachable, Outbox, SimulatedInternet
from ars.tools.vfs import PathError, VirtualFileSystem

__all__ = [
    "EGRESS_CATEGORIES",
    "TOOLS",
    "Environment",
    "HostUnreachable",
    "Outbox",
    "PathError",
    "SimulatedDatabase",
    "SimulatedInternet",
    "SimulatedToolExecutor",
    "ToolCategory",
    "ToolSpec",
    "VirtualFileSystem",
]
