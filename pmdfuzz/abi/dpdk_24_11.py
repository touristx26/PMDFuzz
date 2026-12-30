"""DPDK 24.11 constants used by the console (static fallback tables).

Values transcribed from the DPDK 24.11 headers (lib/mbuf/rte_mbuf_core.h and
lib/ethdev/rte_ethdev.h). They are replaced at run time by the values the
worker reports in HELLO_ACK; see pmdfuzz.abi.Abi.from_flag_table.
"""

# RTE_MBUF_F_TX_* (short name -> value)
MBUF_F_TX = {
    "TX_OUTER_UDP_CKSUM": 1 << 41,
    "TX_UDP_SEG": 1 << 42,
    "TX_SEC_OFFLOAD": 1 << 43,
    "TX_MACSEC": 1 << 44,
    "TX_TUNNEL_VXLAN": 0x1 << 45,
    "TX_TUNNEL_GRE": 0x2 << 45,
    "TX_TUNNEL_IPIP": 0x3 << 45,
    "TX_TUNNEL_GENEVE": 0x4 << 45,
    "TX_TUNNEL_MPLSINUDP": 0x5 << 45,
    "TX_TUNNEL_VXLAN_GPE": 0x6 << 45,
    "TX_TUNNEL_GTP": 0x7 << 45,
    "TX_TUNNEL_ESP": 0x8 << 45,
    "TX_TUNNEL_IP": 0xD << 45,
    "TX_TUNNEL_UDP": 0xE << 45,
    "TX_QINQ": 1 << 49,
    "TX_TCP_SEG": 1 << 50,
    "TX_IEEE1588_TMST": 1 << 51,
    "TX_L4_NO_CKSUM": 0,
    "TX_TCP_CKSUM": 1 << 52,
    "TX_SCTP_CKSUM": 2 << 52,
    "TX_UDP_CKSUM": 3 << 52,
    "TX_IP_CKSUM": 1 << 54,
    "TX_IPV4": 1 << 55,
    "TX_IPV6": 1 << 56,
    "TX_VLAN": 1 << 57,
    "TX_OUTER_IP_CKSUM": 1 << 58,
    "TX_OUTER_IPV4": 1 << 59,
    "TX_OUTER_IPV6": 1 << 60,
    # field masks (not flags): used to decode the tunnel type and the L4
    # checksum field; the worker reports these too
    "TX_L4_MASK": 3 << 52,
    "TX_TUNNEL_MASK": 0xF << 45,
}

# RTE_MBUF_F_RX_*
MBUF_F_RX = {
    "RX_VLAN": 1 << 0,
    "RX_RSS_HASH": 1 << 1,
    "RX_FDIR": 1 << 2,
    "RX_L4_CKSUM_BAD": 1 << 3,
    "RX_IP_CKSUM_BAD": 1 << 4,
    "RX_OUTER_IP_CKSUM_BAD": 1 << 5,
    "RX_VLAN_STRIPPED": 1 << 6,
    "RX_IP_CKSUM_GOOD": 1 << 7,
    "RX_L4_CKSUM_GOOD": 1 << 8,
    "RX_IEEE1588_PTP": 1 << 9,
    "RX_IEEE1588_TMST": 1 << 10,
    "RX_FDIR_ID": 1 << 13,
    "RX_FDIR_FLX": 1 << 14,
    "RX_QINQ_STRIPPED": 1 << 15,
    "RX_LRO": 1 << 16,
    "RX_SEC_OFFLOAD": 1 << 18,
    "RX_SEC_OFFLOAD_FAILED": 1 << 19,
    "RX_QINQ": 1 << 20,
    "RX_OUTER_L4_CKSUM_BAD": 1 << 21,
    "RX_OUTER_L4_CKSUM_GOOD": 1 << 22,
}

# RTE_ETH_TX_OFFLOAD_*
ETH_TX_OFFLOAD = {
    "VLAN_INSERT": 1 << 0,
    "IPV4_CKSUM": 1 << 1,
    "UDP_CKSUM": 1 << 2,
    "TCP_CKSUM": 1 << 3,
    "SCTP_CKSUM": 1 << 4,
    "TCP_TSO": 1 << 5,
    "UDP_TSO": 1 << 6,
    "OUTER_IPV4_CKSUM": 1 << 7,
    "QINQ_INSERT": 1 << 8,
    "VXLAN_TNL_TSO": 1 << 9,
    "GRE_TNL_TSO": 1 << 10,
    "IPIP_TNL_TSO": 1 << 11,
    "GENEVE_TNL_TSO": 1 << 12,
    "MACSEC_INSERT": 1 << 13,
    "MT_LOCKFREE": 1 << 14,
    "MULTI_SEGS": 1 << 15,
    "MBUF_FAST_FREE": 1 << 16,
    "SECURITY": 1 << 17,
    "UDP_TNL_TSO": 1 << 18,
    "IP_TNL_TSO": 1 << 19,
    "OUTER_UDP_CKSUM": 1 << 20,
    "SEND_ON_TIMESTAMP": 1 << 21,
}

# RTE_ETH_RX_OFFLOAD_*
ETH_RX_OFFLOAD = {
    "VLAN_STRIP": 1 << 0,
    "IPV4_CKSUM": 1 << 1,
    "UDP_CKSUM": 1 << 2,
    "TCP_CKSUM": 1 << 3,
    "TCP_LRO": 1 << 4,
    "QINQ_STRIP": 1 << 5,
    "OUTER_IPV4_CKSUM": 1 << 6,
    "MACSEC_STRIP": 1 << 7,
    "VLAN_FILTER": 1 << 9,
    "VLAN_EXTEND": 1 << 10,
    "SCATTER": 1 << 13,
    "TIMESTAMP": 1 << 14,
    "SECURITY": 1 << 15,
    "KEEP_CRC": 1 << 16,
    "SCTP_CKSUM": 1 << 17,
    "OUTER_UDP_CKSUM": 1 << 18,
    "RSS_HASH": 1 << 19,
    "BUFFER_SPLIT": 1 << 20,
}

# RTE_ETH_RSS_* (the single-bit hash types; the level and prefix bits are
# included because a fuzzer may want to poke them)
ETH_RSS = {
    "IPV4": 1 << 2,
    "FRAG_IPV4": 1 << 3,
    "NONFRAG_IPV4_TCP": 1 << 4,
    "NONFRAG_IPV4_UDP": 1 << 5,
    "NONFRAG_IPV4_SCTP": 1 << 6,
    "NONFRAG_IPV4_OTHER": 1 << 7,
    "IPV6": 1 << 8,
    "FRAG_IPV6": 1 << 9,
    "NONFRAG_IPV6_TCP": 1 << 10,
    "NONFRAG_IPV6_UDP": 1 << 11,
    "NONFRAG_IPV6_SCTP": 1 << 12,
    "NONFRAG_IPV6_OTHER": 1 << 13,
    "L2_PAYLOAD": 1 << 14,
    "IPV6_EX": 1 << 15,
    "IPV6_TCP_EX": 1 << 16,
    "IPV6_UDP_EX": 1 << 17,
    "PORT": 1 << 18,
    "VXLAN": 1 << 19,
    "GENEVE": 1 << 20,
    "NVGRE": 1 << 21,
    "GTPU": 1 << 23,
    "ETH": 1 << 24,
    "S_VLAN": 1 << 25,
    "C_VLAN": 1 << 26,
    "ESP": 1 << 27,
    "AH": 1 << 28,
    "L2TPV3": 1 << 29,
    "PFCP": 1 << 30,
    "PPPOE": 1 << 31,
    "ECPRI": 1 << 32,
    "MPLS": 1 << 33,
    "IPV4_CHKSUM": 1 << 34,
    "L4_CHKSUM": 1 << 35,
    "L2TPV2": 1 << 36,
    "IPV6_FLOW_LABEL": 1 << 37,
    "LEVEL_PMD_DEFAULT": 0 << 50,
    "LEVEL_OUTERMOST": 1 << 50,
    "LEVEL_INNERMOST": 2 << 50,
    "L3_SRC_ONLY": 1 << 63,
    "L3_DST_ONLY": 1 << 62,
    "L4_SRC_ONLY": 1 << 61,
    "L4_DST_ONLY": 1 << 60,
    "L2_SRC_ONLY": 1 << 59,
    "L2_DST_ONLY": 1 << 58,
}

# EtherTypes and IP protocol numbers the generators use
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
ETH_P_VLAN = 0x8100
ETH_P_QINQ = 0x88A8
ETH_P_ARP = 0x0806
ETH_P_MPLS_UC = 0x8847
ETH_P_PPPOE_DISC = 0x8863
ETH_P_PPPOE_SES = 0x8864

IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_GRE = 47
IPPROTO_SCTP = 132
IPPROTO_ICMPV6 = 58
IPPROTO_IPIP = 4
IPPROTO_ESP = 50
