"""What the TX offload flags mean, and what makes a combination invalid.

The table below is the console's knowledge of the DPDK TX offload contract:
which port offload and which header layout each mbuf flag requires, and what
the application must do to the packet bytes before handing the mbuf to the
PMD. Generators use it to build *valid* offloaded packets, mutators use it to
break exactly one requirement at a time, and the oracles use it to decide what
the wire should look like when a requirement is not met.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..abi import Abi
from ..abi.dpdk_24_11 import (ETH_P_IP, ETH_P_IPV6, IPPROTO_SCTP, IPPROTO_TCP,
                              IPPROTO_UDP)
from .caps import PortCaps
from .case import PortCfg
from .pkt import Pkt


@dataclass(frozen=True)
class TxRule:
    """One TX offload: what requests it, and what it needs to be valid."""

    port: str            # port tx offload short name (abi.tx_offload)
    flags: tuple         # requirements on the mbuf ol_flags, see the helpers
    l3: str | None = None          # "ipv4" | "ipv6" | None
    l4: str | None = None          # "tcp" | "udp" | "sctp" | None
    min_l3: int = 0
    min_l4: int = 0
    tso: bool = False
    tunnel: bool = False
    prep: tuple = ()     # what the application must do to the bytes
    note: str = ""


# -- requirement helpers (plain tuples so the table stays data) ---------------

def F(name: str):
    """The named mbuf flag must be set."""
    return ("flag", name)


def ANY(*names: str):
    """At least one of the named flags must be set."""
    return ("any", names)


def L4(*names: str):
    """The L4 checksum field (TX_L4_MASK) must equal one of the names."""
    return ("l4", names)


def TUN(*names: str):
    """The tunnel field (TX_TUNNEL_MASK) must equal one of the names."""
    return ("tunnel", names)


TX_RULES = (
    TxRule("IPV4_CKSUM", (F("TX_IP_CKSUM"), F("TX_IPV4")), l3="ipv4", min_l3=20,
           prep=("zero_ip_cksum",), note="the PMD fills the IPv4 header checksum"),
    TxRule("UDP_CKSUM", (L4("TX_UDP_CKSUM"),), l4="udp", min_l4=8,
           prep=("pseudo_cksum",)),
    TxRule("TCP_CKSUM", (L4("TX_TCP_CKSUM"),), l4="tcp", min_l4=20,
           prep=("pseudo_cksum",)),
    TxRule("SCTP_CKSUM", (L4("TX_SCTP_CKSUM"),), l4="sctp", min_l4=12,
           prep=("zero_sctp_crc",)),
    TxRule("TCP_TSO", (F("TX_TCP_SEG"), L4("TX_TCP_CKSUM"), ANY("TX_IPV4", "TX_IPV6")),
           l4="tcp", min_l4=20, tso=True, prep=("pseudo_cksum",),
           note="the PMD segments the payload into tso_segsz chunks"),
    TxRule("UDP_TSO", (F("TX_UDP_SEG"), L4("TX_UDP_CKSUM"), ANY("TX_IPV4", "TX_IPV6")),
           l4="udp", min_l4=8, tso=True, prep=("pseudo_cksum",)),
    TxRule("VLAN_INSERT", (F("TX_VLAN"),),
           note="the PMD inserts one VLAN tag carrying vlan_tci"),
    TxRule("QINQ_INSERT", (F("TX_QINQ"), F("TX_VLAN")),
           note="the PMD inserts an outer tag and an inner tag"),
    TxRule("OUTER_IPV4_CKSUM", (F("TX_OUTER_IP_CKSUM"), F("TX_OUTER_IPV4")),
           tunnel=True, prep=("zero_outer_ip_cksum",)),
    TxRule("OUTER_UDP_CKSUM", (F("TX_OUTER_UDP_CKSUM"),), tunnel=True),
    TxRule("VXLAN_TNL_TSO", (F("TX_TCP_SEG"), L4("TX_TCP_CKSUM"), TUN("TX_TUNNEL_VXLAN")),
           tso=True, tunnel=True),
    TxRule("GENEVE_TNL_TSO", (F("TX_TCP_SEG"), L4("TX_TCP_CKSUM"), TUN("TX_TUNNEL_GENEVE")),
           tso=True, tunnel=True),
    TxRule("IPIP_TNL_TSO", (F("TX_TCP_SEG"), L4("TX_TCP_CKSUM"), TUN("TX_TUNNEL_IPIP")),
           tso=True, tunnel=True),
    TxRule("GRE_TNL_TSO", (F("TX_TCP_SEG"), L4("TX_TCP_CKSUM"), TUN("TX_TUNNEL_GRE")),
           tso=True, tunnel=True),
    TxRule("UDP_TNL_TSO", (F("TX_TCP_SEG"), L4("TX_TCP_CKSUM"), TUN("TX_TUNNEL_UDP")),
           tso=True, tunnel=True),
    TxRule("IP_TNL_TSO", (F("TX_TCP_SEG"), L4("TX_TCP_CKSUM"), TUN("TX_TUNNEL_IP")),
           tso=True, tunnel=True),
    TxRule("SECURITY", (F("TX_SEC_OFFLOAD"),)),
    TxRule("MACSEC_INSERT", (F("TX_MACSEC"),)),
    TxRule("SEND_ON_TIMESTAMP", (F("TX_IEEE1588_TMST"),)),
)

RULES_BY_PORT = {rule.port: rule for rule in TX_RULES}

_L4_PROTO = {"tcp": IPPROTO_TCP, "udp": IPPROTO_UDP, "sctp": IPPROTO_SCTP}
_L3_ETHERTYPE = {"ipv4": ETH_P_IP, "ipv6": ETH_P_IPV6}


@dataclass(frozen=True)
class Violation:
    """One way in which a packet, its mbuf and its port disagree."""

    code: str
    detail: str
    severity: str = "error"   # "error" | "info"


def _satisfied(req, ol_flags: int, abi: Abi) -> bool:
    kind, names = req
    table = abi.mbuf_tx
    if kind == "flag":
        return (ol_flags & table[names]) == table[names]
    if kind == "any":
        return any((ol_flags & table[n]) == table[n] for n in names)
    if kind == "l4":
        mask = table["TX_L4_MASK"]
        return any((ol_flags & mask) == table[n] for n in names)
    if kind == "tunnel":
        mask = table["TX_TUNNEL_MASK"]
        return any((ol_flags & mask) == table[n] for n in names)
    raise ValueError(f"unknown requirement kind {kind!r}")


def triggered_rules(ol_flags: int, abi: Abi | None = None) -> list[TxRule]:
    """The rules whose mbuf flags are all present in ``ol_flags``."""
    abi = abi or Abi()
    return [rule for rule in TX_RULES
            if all(_satisfied(req, ol_flags, abi) for req in rule.flags)]


def port_offloads_for(ol_flags: int, abi: Abi | None = None) -> set[str]:
    """Port TX offloads a packet with these flags needs."""
    return {rule.port for rule in triggered_rules(ol_flags, abi)}


def prep_for(ol_flags: int, abi: Abi | None = None) -> set[str]:
    """Byte-level preparation the application owes the PMD for these flags."""
    out: set[str] = set()
    for rule in triggered_rules(ol_flags, abi):
        out.update(rule.prep)
    return out


def l4_checksum_flag(ol_flags: int, abi: Abi | None = None) -> int:
    abi = abi or Abi()
    return ol_flags & abi.mbuf_tx["TX_L4_MASK"]


def tunnel_flag(ol_flags: int, abi: Abi | None = None) -> int:
    abi = abi or Abi()
    return ol_flags & abi.mbuf_tx["TX_TUNNEL_MASK"]


def check_tx(pkt: Pkt, cfg: PortCfg, caps: PortCaps | None = None) -> list[Violation]:
    """List everything inconsistent about sending ``pkt`` on a port with ``cfg``.

    With ``caps`` the PMD's capabilities are checked too. Entries with
    severity "info" are deliberate overrides rather than mistakes.
    """
    abi = caps.abi if caps is not None else Abi()
    table = abi.mbuf_tx
    meta = pkt.meta
    flags = meta.ol_flags
    truth = pkt.truth
    out: list[Violation] = []

    def bad(code: str, detail: str, severity: str = "error"):
        out.append(Violation(code, detail, severity))

    # -- flags that contradict each other ------------------------------------
    if (flags & table["TX_IPV4"]) and (flags & table["TX_IPV6"]):
        bad("both_ip_versions", "TX_IPV4 and TX_IPV6 are both set")
    if (flags & table["TX_IP_CKSUM"]) and not (flags & table["TX_IPV4"]):
        bad("ip_cksum_without_ipv4", "TX_IP_CKSUM needs TX_IPV4")
    l4 = l4_checksum_flag(flags, abi)
    if (flags & table["TX_TCP_SEG"]) and l4 != table["TX_TCP_CKSUM"]:
        bad("tso_without_l4_cksum", "TX_TCP_SEG needs TX_TCP_CKSUM")
    if (flags & table["TX_UDP_SEG"]) and l4 != table["TX_UDP_CKSUM"]:
        bad("uso_without_l4_cksum", "TX_UDP_SEG needs TX_UDP_CKSUM")
    if (flags & table["TX_QINQ"]) and not (flags & table["TX_VLAN"]):
        bad("qinq_without_vlan", "TX_QINQ needs TX_VLAN")

    # -- every requested offload against the port and the packet -------------
    for rule in triggered_rules(flags, abi):
        port_bit = abi.tx_offload.get(rule.port)
        if port_bit is None:
            bad("unknown_port_offload", f"no port offload named {rule.port} in this DPDK version")
            continue
        if not (cfg.tx_offloads & port_bit):
            bad("port_offload_off", f"the mbuf asks for {rule.port} but the port does not have it enabled")
        if caps is not None and not (caps.tx_offload_capa & port_bit):
            bad("unsupported_by_pmd", f"the PMD does not support {rule.port}")
        if truth is not None:
            if rule.l3 and truth.eth_type != _L3_ETHERTYPE[rule.l3]:
                bad("wrong_l3", f"{rule.port} needs an {rule.l3} packet, the bytes are 0x{truth.eth_type:04x}")
            if rule.l4 and truth.ip_proto != _L4_PROTO[rule.l4]:
                bad("wrong_l4", f"{rule.port} needs {rule.l4}, the bytes carry protocol {truth.ip_proto}")
            if rule.min_l3 and truth.l3_len < rule.min_l3:
                bad("l3_too_short", f"{rule.port} needs l3_len >= {rule.min_l3}, the bytes have {truth.l3_len}")
            if rule.min_l4 and truth.l4_len < rule.min_l4:
                bad("l4_too_short", f"{rule.port} needs l4_len >= {rule.min_l4}, the bytes have {truth.l4_len}")
        if rule.tso and meta.tso_segsz == 0:
            bad("tso_segsz_zero", f"{rule.port} needs a non-zero tso_segsz")
        if rule.tunnel and not (meta.outer_l2_len or meta.outer_l3_len):
            bad("tunnel_without_outer_lens", f"{rule.port} needs outer_l2_len / outer_l3_len")

    # -- declared lengths against the bytes ----------------------------------
    if truth is not None:
        for name in ("l2_len", "l3_len", "l4_len"):
            declared = getattr(meta, name)
            actual = getattr(truth, name)
            if declared != actual:
                bad(f"{name}_mismatch", f"mbuf {name} is {declared}, the bytes have {actual}")

    # -- structure -----------------------------------------------------------
    if pkt.n_segs > 1 and not (cfg.tx_offloads & abi.tx_offload.get("MULTI_SEGS", 0)):
        bad("multi_seg_without_offload", "a multi-segment chain needs MULTI_SEGS on the port")
    for name, value in meta.overrides.items():
        bad(f"override_{name}", f"{name} is forced to {value}", severity="info")
    return out


def summarize(violations: list[Violation]) -> str:
    return "; ".join(f"{v.code}: {v.detail}" for v in violations) or "valid"
