"""Case, port configuration and TX specification."""

from __future__ import annotations

import itertools
import time
from dataclasses import dataclass, field, replace

from .. import proto as P
from .ops import Op
from .pkt import HwDesc, Pkt

# Case ids only have to be unique within a run and roughly ordered so that a
# batch can be described to a receiver as a [lo, hi] range. The base is taken
# from the clock so that ids from different runs do not collide either.
_BASE = ((time.time_ns() >> 20) & 0xFFFFFFFF) << 20
_counter = itertools.count(1)


def next_case_id() -> int:
    return _BASE + next(_counter)


@dataclass(frozen=True)
class PortCfg:
    """Port configuration applied before a case runs.

    The worker only reconfigures when this differs from what the port
    currently has (or when ``flags`` asks for a forced reconfigure). Zero
    thresholds mean "use the PMD default".
    """

    mtu: int = 1500
    rx_offloads: int = 0
    tx_offloads: int = 0
    nb_rx_q: int = 1
    nb_tx_q: int = 1
    nb_rx_desc: int = 1024
    nb_tx_desc: int = 1024
    rx_free_thresh: int = 0
    tx_free_thresh: int = 0
    tx_rs_thresh: int = 0
    lpbk_mode: int = 0
    adv_flags: int = 0
    pvid: int = 0
    inner_vlan_tpid: int = 0
    rx_drop_en: int = 0
    rss_hf: int = 0
    max_lro_pkt_size: int = 0
    flags: int = 0

    def with_(self, **kw) -> "PortCfg":
        return replace(self, **kw)


@dataclass(frozen=True)
class TxSpec:
    """How the packet list of a case is transmitted."""

    queue: int = 0
    cycles: int = 1          # send the whole list this many times
    gap_us: int = 0          # pause between cycles
    drain_us: int = 0        # max wait for the PMD to return all mbufs
    flags: int = 0           # FZ_TX_F_* (also carried in fz_case_hdr.tx_flags)

    def with_(self, **kw) -> "TxSpec":
        return replace(self, **kw)


@dataclass(frozen=True)
class Case:
    """One test case: port configuration, optional ops, packets, TX settings.

    ``tag_lo`` / ``tag_hi`` only matter for receiving roles. ``name`` and
    ``provenance`` are console-side bookkeeping and never go on the wire.
    """

    case_id: int
    cfg: PortCfg = PortCfg()
    pkts: tuple[Pkt, ...] = ()
    ops: tuple[Op, ...] = ()
    hw: tuple[HwDesc, ...] = ()
    role: int = P.Role.TX
    tx: TxSpec = TxSpec()
    flags: int = 0
    timeout_us: int = 0
    expect_pkts: int = 0
    tag_lo: int | None = None
    tag_hi: int | None = None
    hw_flags: int = 0
    name: str = ""
    provenance: dict = field(default_factory=dict, compare=False)

    def with_(self, **kw) -> "Case":
        return replace(self, **kw)

    def for_role(self, role: int, expect_pkts: int = 0, timeout_us: int = 0,
                 extra_flags: int = 0,
                 tag_range: tuple[int, int] | None = None) -> "Case":
        """Derive the variant of this case that one worker executes.

        Receivers get the tag range to accept and no packets; senders keep
        the packets. Everyone gets the same port configuration.
        """
        receiving = role in (P.Role.RX, P.Role.ECHO)
        if receiving:
            lo, hi = tag_range if tag_range else (self.case_id, self.case_id)
        else:
            lo, hi = None, None
        return replace(
            self, role=role,
            pkts=() if role in (P.Role.RX, P.Role.INJECT) else self.pkts,
            tag_lo=lo, tag_hi=hi,
            expect_pkts=expect_pkts if receiving else 0,
            timeout_us=timeout_us or self.timeout_us,
            flags=self.flags | extra_flags,
        )

    @property
    def n_copies(self) -> int:
        """How many packets this case puts on the wire when sent."""
        return sum(pkt.copies for pkt in self.pkts) * max(self.tx.cycles, 1)

    @property
    def is_offloaded(self) -> bool:
        return any(pkt.meta.ol_flags for pkt in self.pkts) or bool(self.cfg.tx_offloads)
