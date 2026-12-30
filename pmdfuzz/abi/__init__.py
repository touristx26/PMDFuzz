"""Constant tables for one DPDK version.

``Abi`` maps short names (the ones used in case files) to the numeric values
of a specific DPDK version, for mbuf flags, port offloads and RSS types.

The static tables are a convenience for offline work. At run time the worker
reports the authoritative values in ``HELLO_ACK`` and
:meth:`Abi.from_flag_table` rebuilds the tables from them, so a mismatch
between the console and the DPDK under test cannot silently change a test.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import dpdk_24_11

KINDS = ("mbuf_tx", "mbuf_rx", "tx_offload", "rx_offload", "rss")

_PREFIXES = {
    # mbuf flag names keep their TX_ / RX_ prefix in the short form
    "RTE_MBUF_F_": "mbuf",
    "RTE_ETH_TX_OFFLOAD_": "tx_offload",
    "RTE_ETH_RX_OFFLOAD_": "rx_offload",
    "RTE_ETH_RSS_": "rss",
}


@dataclass
class Abi:
    """Short name -> value tables for one DPDK version."""

    version: str = "24.11"
    mbuf_tx: dict[str, int] = field(default_factory=lambda: dict(dpdk_24_11.MBUF_F_TX))
    mbuf_rx: dict[str, int] = field(default_factory=lambda: dict(dpdk_24_11.MBUF_F_RX))
    tx_offload: dict[str, int] = field(default_factory=lambda: dict(dpdk_24_11.ETH_TX_OFFLOAD))
    rx_offload: dict[str, int] = field(default_factory=lambda: dict(dpdk_24_11.ETH_RX_OFFLOAD))
    rss: dict[str, int] = field(default_factory=lambda: dict(dpdk_24_11.ETH_RSS))
    source: str = "static"

    def table(self, kind: str) -> dict[str, int]:
        if kind not in KINDS:
            raise KeyError(f"unknown flag kind {kind!r}")
        return getattr(self, kind)

    def mask(self, kind: str, names) -> int:
        """OR together the values of ``names``; unknown names raise KeyError.

        ``bitN`` (the spelling :meth:`names` uses for a bit with no name in
        this version) is accepted so that a mask survives a names round trip.
        """
        table = self.table(kind)
        out = 0
        for name in names:
            if name not in table:
                m = re.fullmatch(r"bit(\d{1,2})", name)
                if m and int(m.group(1)) < 64:
                    out |= 1 << int(m.group(1))
                    continue
                raise KeyError(f"{kind}: unknown flag {name!r} for DPDK {self.version}")
            out |= table[name]
        return out

    def names(self, kind: str, value: int) -> list[str]:
        """Split a mask into the names of the fields that are set.

        Multi-bit fields (tunnel type, L4 checksum, RSS level) are reported by
        their composite name when every bit of the field is present in the
        value and no longer composite entry covers it; the remaining bits are
        reported individually. Bits with no name are returned as ``bit<N>``.
        """
        table = self.table(kind)
        singles = {bit: name for name, bit in table.items()
                   if bit and bit & (bit - 1) == 0}
        out: list[str] = []
        left = value
        composites = sorted(((bit, name) for name, bit in table.items()
                             if bit and bit & (bit - 1)), reverse=True)
        for bit, name in composites:
            if left & bit == bit:
                out.append(name)
                left &= ~bit
        for pos in range(64):
            if left & (1 << pos):
                out.append(singles.get(1 << pos, f"bit{pos}"))
        return out

    def name(self, kind: str, value: int) -> str:
        table = self.table(kind)
        for name, bit in table.items():
            if bit == value:
                return name
        return f"0x{value:x}"

    @classmethod
    def from_flag_table(cls, table: dict[str, int], base: "Abi | None" = None,
                        version: str | None = None) -> "Abi":
        """Build an Abi from the worker's ``HELLO_ACK`` flag table.

        Names are the full C macro names. Anything the worker did not report
        falls back to ``base`` (the static table for the same version).
        """
        base = base or cls()
        abi = cls(version=version or base.version, source="hello",
                  mbuf_tx=dict(base.mbuf_tx), mbuf_rx=dict(base.mbuf_rx),
                  tx_offload=dict(base.tx_offload), rx_offload=dict(base.rx_offload),
                  rss=dict(base.rss))
        seen = set()
        for full, value in table.items():
            for prefix, kind in _PREFIXES.items():
                if not full.startswith(prefix):
                    continue
                short = full[len(prefix):]
                if kind == "mbuf":
                    kind = "mbuf_tx" if short.startswith("TX_") else "mbuf_rx"
                abi.table(kind)[short] = value
                seen.add(full)
                break
        return abi


_DEFAULT = Abi()


def default_abi() -> Abi:
    """A fresh copy of the built-in 24.11 tables."""
    return Abi()
