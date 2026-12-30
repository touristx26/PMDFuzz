"""PMD profiles: the numbers a mutator should try.

The hinic3 profile comes from ``docs/PMD_NOTES.md`` (section references in
the comments); the generic profile has the usual boundaries and nothing
PMD-specific. :func:`get_profile` picks one from a port's capabilities.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ...abi import Abi
from ...model import PortCaps

# RTE_PTYPE_* values that matter to a TX path (rte_mbuf_ptype.h)
PTYPE_TUNNEL_IP = 0x00001000
PTYPE_TUNNEL_GRE = 0x00002000
PTYPE_TUNNEL_VXLAN = 0x00003000
PTYPE_TUNNEL_NVGRE = 0x00004000
PTYPE_TUNNEL_GENEVE = 0x00005000
PTYPE_TUNNEL_GRENAT = 0x00006000
PTYPE_TUNNEL_GTPC = 0x00007000
PTYPE_TUNNEL_GTPU = 0x00008000
PTYPE_TUNNEL_ESP = 0x00009000
PTYPE_TUNNEL_L2TP = 0x0000A000
PTYPE_TUNNEL_VXLAN_GPE = 0x0000B000
PTYPE_TUNNEL_MPLS_IN_GRE = 0x0000C000
PTYPE_TUNNEL_MPLS_IN_UDP = 0x0000D000
PTYPE_TUNNEL_MASK = 0x0000F000


@dataclass
class Profile:
    """Boundary values and constraints of one PMD."""

    name: str
    nb_segs: list              # declared nb_segs worth forcing
    tso_segsz: list
    l2_len: list
    l3_len: list
    l4_len: list
    data_len: list             # segment data_len overrides
    pkt_len: list
    desc: list                 # queue depth
    mtu: list
    thresh: list               # rx_free_thresh / tx_free_thresh / tx_rs_thresh
    devargs: dict              # name -> (min, default)
    flow_items: list
    flow_actions: list
    notes: list
    # ---- beyond the minimum contract ------------------------------------
    real_segs: list = field(default_factory=list)       # chain lengths worth building
    outer_l2_len: list = field(default_factory=list)
    outer_l3_len: list = field(default_factory=list)
    refcnt: list = field(default_factory=list)
    data_off: list = field(default_factory=list)
    buf_len: list = field(default_factory=list)
    vlan_tci: list = field(default_factory=list)
    packet_type: list = field(default_factory=list)
    mbuf_size: int = 128                              # sizeof(struct rte_mbuf)
    max_payload_offset: int = 0
    max_tso_segsz: int = 0
    non_tso_max_pkt_len: list = field(default_factory=list)
    tx_offloads: list = field(default_factory=list)
    rx_offloads: list = field(default_factory=list)
    rss_types: list = field(default_factory=list)
    tx_tunnel_types: list = field(default_factory=list)   # tunnel types TX offload accepts
    devarg_values: dict = field(default_factory=dict)
    queue_depth: tuple = (0, 0)
    mtu_range: tuple = (0, 0)
    lro_max: int = 0
    reta_size: int = 0
    max_mac_addrs: int = 0
    min_rx_bufsize: int = 0
    desc_valid: list = field(default_factory=list)

    def describe(self) -> str:
        lines = [f"profile {self.name}"]
        for key in ("nb_segs", "real_segs", "tso_segsz", "l2_len", "l3_len", "l4_len",
                    "outer_l2_len", "outer_l3_len", "data_len", "pkt_len", "desc",
                    "mtu", "thresh", "refcnt", "data_off", "buf_len", "vlan_tci",
                    "packet_type"):
            values = getattr(self, key)
            if values:
                lines.append(f"  {key:<14} {_fmt(values)}")
        lines.append(f"  mbuf_size {self.mbuf_size}, max payload offset "
                     f"{self.max_payload_offset}, max tso_segsz {self.max_tso_segsz:#x}")
        lines.append(f"  queue depth {self.queue_depth}, mtu {self.mtu_range}, "
                     f"lro max {self.lro_max}, reta {self.reta_size}")
        lines.append(f"  tx offloads: {' '.join(self.tx_offloads) or '-'}")
        lines.append(f"  rx offloads: {' '.join(self.rx_offloads) or '-'}")
        lines.append(f"  tx tunnel types: {' '.join(self.tx_tunnel_types) or '-'}")
        lines.append(f"  devargs: {', '.join(f'{k}={v}' for k, v in self.devargs.items())}")
        lines.append(f"  flow items: {' '.join(self.flow_items)}")
        lines.append(f"  flow actions: {' '.join(self.flow_actions)}")
        lines += [f"  note: {n}" for n in self.notes]
        return "\n".join(lines)


def _fmt(values) -> str:
    out = []
    for v in values:
        out.append(f"{v:#x}" if isinstance(v, int) and v > 255 else str(v))
    return " ".join(out)


HINIC3 = Profile(
    name="hinic3",
    # notes 4.4 / 4.5: nb_segs >= 38 walks 37 ->next without a NULL check,
    # the compact path walks 28, nb_segs > 255 is rejected, and a first
    # segment shorter than the payload offset with nb_segs > 38 is rejected
    nb_segs=[1, 2, 3, 27, 28, 29, 37, 38, 39, 40, 64, 255, 256, 65535],
    real_segs=[1, 2, 3, 4, 8, 16, 27, 28, 29, 32, 37, 38, 39, 64],
    # notes 4.4: tso_segsz == 0 and > 0x3FFF are rejected
    tso_segsz=[0, 1, 2, 64, 256, 536, 1398, 1440, 1452, 1460, 1461,
               0x3FFE, 0x3FFF, 0x4000, 0x8000, 65535],
    # l2_len is 7 bits, l3_len 9, l4_len 8 in struct rte_mbuf
    l2_len=[0, 1, 2, 13, 14, 15, 16, 17, 18, 22, 26, 30, 38, 52, 56, 64, 127],
    l3_len=[0, 1, 2, 19, 20, 21, 24, 28, 40, 44, 48, 60, 64, 255, 256, 511],
    l4_len=[0, 1, 2, 7, 8, 9, 11, 12, 16, 19, 20, 21, 28, 32, 40, 60, 128, 255],
    outer_l2_len=[0, 1, 13, 14, 18, 22, 127],
    outer_l3_len=[0, 1, 19, 20, 40, 44, 60, 511],
    # notes 4.4: a compact WQE rejects a first segment longer than 0x3FFF;
    # a segment with data_len == 0 is rejected by the DMA mapping
    data_len=[0, 1, 2, 3, 0x3FFE, 0x3FFF, 0x4000, 0x4001, 8192, 16384, 65535],
    # notes 4.4: a non-TSO packet longer than 65536 is rejected (9626 on SP230)
    pkt_len=[0, 1, 2, 59, 60, 64, 65, 128, 1500, 1514, 1518, 2000, 9000, 9216,
             9626, 65534, 65535, 65536, 65537],
    # notes 3.3 / 3.4: depth 128..16384, rounded up to a power of two
    desc=[128, 256, 512, 1024, 2048, 4096, 8192, 16384,
          0, 1, 127, 129, 255, 257, 16385, 65535],
    desc_valid=[128, 256, 512, 1024, 2048, 4096, 8192, 16384],
    # notes 3.6: MTU 256..9600
    mtu=[256, 257, 282, 1500, 1501, 9000, 9599, 9600, 9601, 0, 68, 65535],
    # notes 3.3 / 3.4: free thresholds must be below depth - 1
    thresh=[0, 1, 2, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 65535],
    devargs={
        "rx_empty_threshold": (0, 3), "tx_free_loop": (0, 1000),
        "tx_pending_limit": (0, 0), "tx_coalescing_time": (0, 0),
        "rx_cqe_compact_en": (0, 1), "rx_cqe_coalesce_num": (0, 0),
        "rx_cqe_timer_loop": (0, 0), "rx_dma_align": (0, 0),
        "rx_empty_loop": (0, 0), "rx_sw_rss": (0, 0), "sw_rss_flush_us": (0, 10),
    },
    devarg_values={
        "rx_dma_align": [0, 1, 2, 7, 8, 15, 16, 63, 64, 128, 256, 512, 513],
        "rx_cqe_compact_en": [0, 1, 2], "rx_sw_rss": [0, 1, 2],
    },
    # notes 7
    flow_items=["ETH", "IPV4", "IPV6", "UDP", "TCP", "VLAN", "VXLAN", "VXLAN_GPE",
                "GENEVE", "GRE", "ICMP", "ANY", "VOID", "END"],
    flow_actions=["QUEUE", "RSS", "DROP", "VOID", "END"],
    notes=[
        "TX reads data_len, ol_flags, tso_segsz, nb_segs, pkt_len, next, l2_len, "
        "l3_len, l4_len, outer_l2_len, outer_l3_len, data_off, buf_addr, buf_len, "
        "vlan_tci, packet_type (notes 4.2)",
        "TX writes the pseudo-header checksum at inner_l3_offset + l3_len without a "
        "bounds check, and clears TX_OUTER_IP_CKSUM in ol_flags on the SP620 IPinIP "
        "path (notes 4.3)",
        "non-TSO packets with nb_segs >= 38 are copied or rejected; nb_segs == 1 "
        "with next != NULL leaks the tail (notes 4.4, 4.7)",
        "queue depth is rounded up to a power of two and must match the first queue "
        "(notes 3.3, 3.4)",
        "the first dev_configure forces SCATTER and MULTI_SEGS on (notes 3.2)",
        "vector RX is unreachable; non-scatter RX trusts the CQE length (notes 5.1, 5.2)",
        "on a DPU, eth/ipv4 -> queue|rss flow rules can cut the management link (notes 7)",
    ],
    refcnt=[0, 1, 2, 3, 255, 256, 65535],
    data_off=[0, 1, 2, 63, 64, 127, 128, 129, 255, 256, 1024, 2047, 2048, 65535],
    buf_len=[0, 1, 64, 128, 512, 1024, 2047, 2048, 2049, 4096, 65535],
    vlan_tci=[0, 1, 0x0FFF, 0x1000, 0x2000, 0xA000, 0xE000, 0xFFFF, 0x8100, 0x88A8],
    packet_type=[0, 0x10, 0x40, 0x110, 0x210, 0x410, 0x500, 0x600,
                 PTYPE_TUNNEL_IP, PTYPE_TUNNEL_GRE, PTYPE_TUNNEL_VXLAN,
                 PTYPE_TUNNEL_NVGRE, PTYPE_TUNNEL_GENEVE, PTYPE_TUNNEL_GRENAT,
                 PTYPE_TUNNEL_GTPC, PTYPE_TUNNEL_GTPU, PTYPE_TUNNEL_ESP,
                 PTYPE_TUNNEL_L2TP, PTYPE_TUNNEL_VXLAN_GPE,
                 PTYPE_TUNNEL_MPLS_IN_GRE, PTYPE_TUNNEL_MPLS_IN_UDP,
                 PTYPE_TUNNEL_MASK, 0x000F3110, 0x000FFFFF],
    mbuf_size=128,
    max_payload_offset=221 << 1,       # notes 4.4: payload_offset >> 1 > 221 rejected
    max_tso_segsz=0x3FFF,
    non_tso_max_pkt_len=[65536, 65537, 9626, 9627],
    tx_offloads=["VLAN_INSERT", "IPV4_CKSUM", "UDP_CKSUM", "TCP_CKSUM", "SCTP_CKSUM",
                 "OUTER_IPV4_CKSUM", "OUTER_UDP_CKSUM", "VXLAN_TNL_TSO", "TCP_TSO",
                 "MULTI_SEGS", "QINQ_INSERT", "GENEVE_TNL_TSO", "IPIP_TNL_TSO",
                 "SECURITY"],
    rx_offloads=["VLAN_STRIP", "IPV4_CKSUM", "UDP_CKSUM", "TCP_CKSUM", "SCTP_CKSUM",
                 "VLAN_FILTER", "SCATTER", "TCP_LRO", "RSS_HASH", "QINQ_STRIP",
                 "SECURITY"],
    rss_types=["IPV4", "FRAG_IPV4", "NONFRAG_IPV4_TCP", "NONFRAG_IPV4_UDP",
               "NONFRAG_IPV4_OTHER", "IPV6", "FRAG_IPV6", "NONFRAG_IPV6_TCP",
               "NONFRAG_IPV6_UDP", "NONFRAG_IPV6_OTHER", "IPV6_EX", "IPV6_TCP_EX",
               "IPV6_UDP_EX"],
    # notes 4.4: only these tunnel types are accepted (GRE is treated as
    # non-tunnel for the checksum offset)
    tx_tunnel_types=["VXLAN", "VXLAN_GPE", "GENEVE", "IPIP", "GRE"],
    queue_depth=(128, 16384),
    mtu_range=(256, 9600),
    lro_max=65536,
    reta_size=256,
    max_mac_addrs=128,
    min_rx_bufsize=1024,
)

GENERIC = Profile(
    name="generic",
    nb_segs=[1, 2, 3, 4, 8, 16, 32, 63, 64, 255, 256, 65535],
    real_segs=[1, 2, 3, 4, 8, 16, 32, 64],
    tso_segsz=[0, 1, 2, 64, 256, 536, 1440, 1460, 1461, 0x3FFF, 0x4000, 65535],
    l2_len=[0, 1, 13, 14, 15, 18, 22, 64, 127],
    l3_len=[0, 1, 19, 20, 21, 24, 40, 60, 255, 256, 511],
    l4_len=[0, 1, 7, 8, 9, 12, 19, 20, 21, 40, 60, 128, 255],
    outer_l2_len=[0, 1, 13, 14, 18, 22, 127],
    outer_l3_len=[0, 1, 19, 20, 40, 60, 511],
    data_len=[0, 1, 2, 3, 0x3FFF, 0x4000, 8192, 65535],
    pkt_len=[0, 1, 2, 59, 60, 64, 65, 128, 1500, 1514, 1518, 9000, 9216,
             65534, 65535, 65536, 65537],
    desc=[0, 1, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 65535],
    desc_valid=[64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384],
    mtu=[0, 68, 1500, 1501, 9000, 9216, 9600, 65535],
    thresh=[0, 1, 2, 31, 32, 33, 64, 128, 256, 65535],
    devargs={},
    devarg_values={},
    flow_items=["ETH", "IPV4", "IPV6", "UDP", "TCP", "VLAN", "VXLAN", "GENEVE",
                "GRE", "ICMP", "ANY", "VOID", "END"],
    flow_actions=["QUEUE", "RSS", "DROP", "VOID", "END"],
    notes=["no PMD-specific knowledge; boundaries only"],
    refcnt=[0, 1, 2, 3, 255, 256, 65535],
    data_off=[0, 1, 2, 64, 127, 128, 129, 1024, 2047, 2048, 65535],
    buf_len=[0, 1, 64, 128, 512, 1024, 2047, 2048, 2049, 4096, 65535],
    vlan_tci=[0, 1, 0x0FFF, 0x1000, 0xA000, 0xFFFF],
    packet_type=[0, 0x10, 0x40, 0x110, 0x210, PTYPE_TUNNEL_IP, PTYPE_TUNNEL_VXLAN,
                 PTYPE_TUNNEL_MASK, 0x000FFFFF],
    mbuf_size=128,
    max_payload_offset=0,
    max_tso_segsz=0xFFFF,
    non_tso_max_pkt_len=[65535, 65536],
    tx_offloads=["VLAN_INSERT", "IPV4_CKSUM", "UDP_CKSUM", "TCP_CKSUM", "SCTP_CKSUM",
                 "OUTER_IPV4_CKSUM", "OUTER_UDP_CKSUM", "QINQ_INSERT", "VXLAN_TNL_TSO",
                 "GRE_TNL_TSO", "IPIP_TNL_TSO", "GENEVE_TNL_TSO", "UDP_TNL_TSO",
                 "IP_TNL_TSO", "TCP_TSO", "UDP_TSO", "MULTI_SEGS", "MBUF_FAST_FREE",
                 "MT_LOCKFREE", "SECURITY", "SEND_ON_TIMESTAMP"],
    rx_offloads=["VLAN_STRIP", "IPV4_CKSUM", "UDP_CKSUM", "TCP_CKSUM", "SCTP_CKSUM",
                 "TCP_LRO", "QINQ_STRIP", "OUTER_IPV4_CKSUM", "OUTER_UDP_CKSUM",
                 "VLAN_FILTER", "VLAN_EXTEND", "SCATTER", "TIMESTAMP", "KEEP_CRC",
                 "RSS_HASH", "BUFFER_SPLIT", "SECURITY"],
    rss_types=["IPV4", "FRAG_IPV4", "NONFRAG_IPV4_TCP", "NONFRAG_IPV4_UDP",
               "NONFRAG_IPV4_SCTP", "NONFRAG_IPV4_OTHER", "IPV6", "FRAG_IPV6",
               "NONFRAG_IPV6_TCP", "NONFRAG_IPV6_UDP", "NONFRAG_IPV6_SCTP",
               "NONFRAG_IPV6_OTHER", "L2_PAYLOAD", "IPV6_EX", "IPV6_TCP_EX",
               "IPV6_UDP_EX", "PORT", "VXLAN", "GENEVE", "NVGRE", "GTPU", "ETH",
               "S_VLAN", "C_VLAN"],
    tx_tunnel_types=["VXLAN", "VXLAN_GPE", "GENEVE", "GRE", "IPIP", "GTP",
                     "MPLSINUDP", "ESP", "IP", "UDP"],
    queue_depth=(64, 16384),
    mtu_range=(68, 9600),
    lro_max=65536,
    reta_size=128,
    max_mac_addrs=128,
    min_rx_bufsize=0,
)

PROFILES = {"hinic3": HINIC3, "generic": GENERIC}


def get_profile(caps: PortCaps | None) -> Profile:
    """The profile for a port: hinic3 for ``net_hinic3``, generic otherwise."""
    if caps is not None and caps.pmd_name == "net_hinic3":
        return HINIC3
    return GENERIC


def get_profile_by_name(name: str) -> Profile:
    try:
        return PROFILES[name]
    except KeyError:
        raise KeyError(f"unknown profile {name!r}; known: {sorted(PROFILES)}") from None


def caps_from_profile(profile: Profile) -> PortCaps:
    """A synthetic PortCaps for offline work (template filtering, mutators).

    It carries the profile's idea of what the PMD supports, so that the
    console can generate cases without a live agent.
    """
    abi = Abi()
    return PortCaps(
        pmd_name="net_hinic3" if profile.name == "hinic3" else "net_generic",
        dpdk_version=abi.version, max_rx_queues=16, max_tx_queues=16,
        min_rx_desc=profile.queue_depth[0], max_rx_desc=profile.queue_depth[1],
        min_tx_desc=profile.queue_depth[0], max_tx_desc=profile.queue_depth[1],
        min_mtu=profile.mtu_range[0], max_mtu=profile.mtu_range[1],
        max_lro_pkt_size=profile.lro_max, reta_size=profile.reta_size,
        rx_offload_capa=abi.mask("rx_offload", profile.rx_offloads),
        tx_offload_capa=abi.mask("tx_offload", profile.tx_offloads),
        rss_offload_capa=abi.mask("rss", profile.rss_types),
        abi=abi)
