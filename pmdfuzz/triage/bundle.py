"""Describe a crash or hang well enough for someone else to reproduce it."""

from __future__ import annotations

import datetime

_LOG_LIMIT = 64 * 1024


def _port_info(port) -> dict:
    caps = getattr(port, "caps", None)
    if caps is None:
        return {}
    return {
        "pmd": caps.pmd_name, "bdf": caps.bdf, "mac": caps.mac,
        "dpdk_version": caps.dpdk_version, "git_hash": caps.git_hash,
        "build_flags": caps.build_flags, "flags": caps.flags,
        "max_mtu": caps.max_mtu, "max_rx_queues": caps.max_rx_queues,
        "max_tx_queues": caps.max_tx_queues,
    }


def make_bundle(kind: str, case, session, env: dict, log: str) -> tuple:
    """Return ``(case, metadata)`` for a crash or hang bundle.

    ``metadata`` records what the console knows about the ports at the moment
    of the failure: PMD, PCI address, DPDK version and commit, build flags,
    plus the caller's ``env`` and the tail of ``log``.
    """
    ports = {}
    for name, port in (getattr(session, "ports", None) or {}).items():
        ports[name] = _port_info(port)
    meta = {
        "kind": kind,
        "case_id": getattr(case, "case_id", 0),
        "name": getattr(case, "name", ""),
        "group": getattr(session, "group_name", ""),
        "ports": ports,
        "env": dict(env or {}),
        "log": (log or "")[-_LOG_LIMIT:],
        "time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    }
    return case, meta
