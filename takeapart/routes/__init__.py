"""Modular FastAPI route registrations for TakeApart.

Each domain module registers its routes against the shared ``app`` and binds
handlers onto the ``takeapart.server`` module namespace for full backward
compatibility with direct callers and regression tests.
"""

from . import (
    agent_routes,
    debug_routes,
    evidence_routes,
    hardware_routes,
    model_routes,
    static_fw_routes,
)

__all__ = [
    "agent_routes",
    "debug_routes",
    "evidence_routes",
    "hardware_routes",
    "model_routes",
    "static_fw_routes",
]
