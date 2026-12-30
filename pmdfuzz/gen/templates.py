"""Packet templates: named header stacks, with and without TX offloads.

A :class:`Template` says which headers a packet has and which port TX
offloads it asks for. :func:`build_pkt` turns one into a :class:`Pkt`: bytes,
segments, mbuf metadata and the :class:`Truth` that describes the bytes.

How the mbuf lengths are declared
---------------------------------

* No offload: ``l2_len`` / ``l3_len`` / ``l4_len`` are the outermost headers
  in the bytes.
* VLAN / QinQ insert: the bytes carry no tag, the PMD adds it
  (``RTE_MBUF_F_TX_VLAN``, ``vlan_tci``).
* Tunnel with inner checksum offload only (VXLAN, GENEVE, GRE): the bytes
  are the complete packet; ``l2_len`` is the whole outer stack plus the
  inner L2 header, which is what the hinic3 PMD expects in this case.
* Tunnel with outer checksum offload or TSO (VXLAN, GENEVE): the bytes are
  the complete first packet; ``outer_l2_len`` and ``outer_l3_len`` are the
  outer L2 and L3 lengths and ``l2_len`` is outer L4 + tunnel header + inner
  L2, so that the inner L3 header starts at
  ``outer_l2_len + outer_l3_len + l2_len``.
* IP-in-IP with any offload: ``l2_len`` is the offset of the inner L3 header
  (``outer_l2_len + outer_l3_len``), ``l3_len`` the inner L3 length.

``Truth`` always mirrors the declared lengths, so ``check_tx`` sees no
mismatch for a template that was built correctly. ``Truth.payload_off`` is
where the 16-byte tag goes: the innermost L4 payload offset, or just after
the DATA chunk header for SCTP.
"""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass, fields, replace

from .. import proto as P
from ..abi import Abi
from ..abi.dpdk_24_11 import (ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, ETH_P_MPLS_UC,
                              ETH_P_PPPOE_SES, ETH_P_QINQ, ETH_P_VLAN,
                              IPPROTO_GRE, IPPROTO_ICMP, IPPROTO_ICMPV6,
                              IPPROTO_IPIP, IPPROTO_SCTP, IPPROTO_TCP,
                              IPPROTO_UDP)
from ..model import MbufMeta, Pkt, PortCaps, PortCfg, Seg, Truth
from ..model.offload import port_offloads_for
from . import packet as pk

TAG_LEN = P.TAG_LEN
ETH_P_TEB = 0x6558          # Transparent Ethernet Bridging (GENEVE, GRE)
IPV6_IN_IP = 41

_L4_PROTO = {"tcp": IPPROTO_TCP, "udp": IPPROTO_UDP, "sctp": IPPROTO_SCTP,
             "icmp": IPPROTO_ICMP, "icmpv6": IPPROTO_ICMPV6, "none": 0}
_TUNNEL_FLAG = {"vxlan": "TX_TUNNEL_VXLAN", "geneve": "TX_TUNNEL_GENEVE",
                "gre": "TX_TUNNEL_GRE", "ipip": "TX_TUNNEL_IPIP",
                "gtpu": "TX_TUNNEL_GTP"}
_TUNNEL_PORT = {"vxlan": pk.VXLAN_UDP_PORT, "geneve": pk.GENEVE_UDP_PORT,
                "gtpu": pk.GTPU_UDP_PORT}

_DEFAULT_RX_OFFLOADS = ("IPV4_CKSUM", "UDP_CKSUM", "TCP_CKSUM", "SCTP_CKSUM",
                        "SCATTER", "VLAN_STRIP", "RSS_HASH")


class UnsupportedTemplate(ValueError):
    """The template asks for something the PMD does not support."""


@dataclass(frozen=True)
class Template:
    """One named packet shape."""

    name: str
    description: str
    kind: str                    # plain | vlan | qinq | tunnel | mpls | pppoe | jumbo | tso | uso | arp
    offloads: tuple = ()         # port TX offload short names the template requests
    l2: str = "eth"              # eth | vlan | qinq | mpls | pppoe
    l3: str = "ipv4"             # ipv4 | ipv6 | arp
    l4: str = "tcp"              # tcp | udp | sctp | icmp | icmpv6 | none
    tunnel: str = ""             # "" | vxlan | geneve | gre | ipip | gtpu
    tunnel_l3: str = "ipv4"      # outer L3 of a tunnel
    ext_headers: int = 0         # IPv6 extension headers between L3 and L4
    payload_len: int = 64
    vlan_tci: int = 100
    outer_vlan_tci: int = 200
    vni: int = 1000
    ip_options: bytes = b""
    tcp_options: bytes = b""

    @property
    def offloaded(self) -> bool:
        return bool(self.offloads)

    @property
    def is_tso(self) -> bool:
        return "TCP_TSO" in self.offloads or "UDP_TSO" in self.offloads

    @property
    def inserts_vlan(self) -> bool:
        return "VLAN_INSERT" in self.offloads or "QINQ_INSERT" in self.offloads


def _t(name, description, kind, offloads=(), **kw) -> Template:
    return Template(name=name, description=description, kind=kind,
                    offloads=tuple(offloads), **kw)


def _register() -> dict:
    T: dict = {}

    def add(t: Template):
        T[t.name] = t

    # ---- plain -------------------------------------------------------------
    for l3 in ("ipv4", "ipv6"):
        for l4 in ("tcp", "udp", "sctp"):
            cks = {"tcp": "TCP_CKSUM", "udp": "UDP_CKSUM", "sctp": "SCTP_CKSUM"}[l4]
            port = ("IPV4_CKSUM",) if l3 == "ipv4" else ()
            add(_t(f"{l3}-{l4}", f"{l3.upper()} {l4.upper()}, software checksums",
                   "plain", l3=l3, l4=l4))
            add(_t(f"{l3}-{l4}-cksum",
                   f"{l3.upper()} {l4.upper()} with checksum offload", "plain",
                   port + (cks,), l3=l3, l4=l4))
    add(_t("ipv4-icmp", "IPv4 ICMP echo request", "plain", l4="icmp"))
    add(_t("ipv4-icmp-cksum", "IPv4 ICMP echo request, IP checksum offloaded",
           "plain", ("IPV4_CKSUM",), l4="icmp"))
    add(_t("ipv6-icmpv6", "IPv6 ICMPv6 echo request", "plain", l3="ipv6",
           l4="icmpv6"))
    add(_t("arp", "ARP request", "arp", l3="arp", l4="none", payload_len=0))
    add(_t("ipv4-tcp-ipoptions", "IPv4 with 8 bytes of IP options", "plain",
           l4="tcp", ip_options=b"\x01\x01\x01\x00\x01\x01\x01\x00"))
    add(_t("ipv4-tcp-ipoptions-cksum", "IPv4 with IP options, checksums offloaded",
           "plain", ("IPV4_CKSUM", "TCP_CKSUM"), l4="tcp",
           ip_options=b"\x01\x01\x01\x00\x01\x01\x01\x00"))
    add(_t("ipv4-tcp-tcpoptions", "TCP with 12 bytes of options (MSS)", "plain",
           l4="tcp", tcp_options=struct.pack("!BBH", 2, 4, 1460) + b"\x01" * 8))
    add(_t("ipv4-tcp-tcpoptions-cksum", "TCP with options, checksums offloaded",
           "plain", ("IPV4_CKSUM", "TCP_CKSUM"), l4="tcp",
           tcp_options=struct.pack("!BBH", 2, 4, 1460) + b"\x01" * 8))
    for n_ext in (1, 2):
        add(_t(f"ipv6-tcp-ext{n_ext}",
               f"IPv6 TCP behind {n_ext} extension header(s)", "plain",
               l3="ipv6", l4="tcp", ext_headers=n_ext))
        add(_t(f"ipv6-tcp-ext{n_ext}-cksum",
               f"IPv6 TCP behind {n_ext} extension header(s), checksum offloaded",
               "plain", ("TCP_CKSUM",), l3="ipv6", l4="tcp", ext_headers=n_ext))
    add(_t("ipv6-udp-ext1", "IPv6 UDP behind a destination-options header",
           "plain", l3="ipv6", l4="udp", ext_headers=1))
    add(_t("ipv6-udp-ext1-cksum",
           "IPv6 UDP behind a destination-options header, checksum offloaded",
           "plain", ("UDP_CKSUM",), l3="ipv6", l4="udp", ext_headers=1))

    # ---- VLAN / QinQ ---------------------------------------------------------
    for l3, l4, cks in (("ipv4", "tcp", "TCP_CKSUM"), ("ipv4", "udp", "UDP_CKSUM"),
                        ("ipv6", "tcp", "TCP_CKSUM")):
        port = ("IPV4_CKSUM",) if l3 == "ipv4" else ()
        add(_t(f"vlan-{l3}-{l4}", f"VLAN-tagged {l3.upper()} {l4.upper()}", "vlan",
               l2="vlan", l3=l3, l4=l4))
        add(_t(f"vlan-{l3}-{l4}-cksum",
               f"VLAN-tagged {l3.upper()} {l4.upper()}, checksums offloaded",
               "vlan", port + (cks,), l2="vlan", l3=l3, l4=l4))
        add(_t(f"vlan-insert-{l3}-{l4}",
               f"{l3.upper()} {l4.upper()}, the PMD inserts the VLAN tag",
               "vlan", ("VLAN_INSERT",) + port + (cks,), l3=l3, l4=l4))
    add(_t("qinq-ipv4-tcp", "QinQ-tagged IPv4 TCP", "qinq", l2="qinq", l4="tcp"))
    add(_t("qinq-ipv4-tcp-cksum", "QinQ-tagged IPv4 TCP, checksums offloaded",
           "qinq", ("IPV4_CKSUM", "TCP_CKSUM"), l2="qinq", l4="tcp"))
    add(_t("qinq-ipv4-udp", "QinQ-tagged IPv4 UDP", "qinq", l2="qinq", l4="udp"))
    add(_t("qinq-insert-ipv4-tcp", "IPv4 TCP, the PMD inserts both VLAN tags",
           "qinq", ("QINQ_INSERT", "VLAN_INSERT", "IPV4_CKSUM", "TCP_CKSUM"),
           l4="tcp"))
    add(_t("qinq-insert-ipv4-udp", "IPv4 UDP, the PMD inserts both VLAN tags",
           "qinq", ("QINQ_INSERT", "VLAN_INSERT", "IPV4_CKSUM", "UDP_CKSUM"),
           l4="udp"))

    # ---- tunnels -------------------------------------------------------------
    for tun in ("vxlan", "geneve"):
        tso_name = {"vxlan": "VXLAN_TNL_TSO", "geneve": "GENEVE_TNL_TSO"}[tun]
        for l3, l4 in (("ipv4", "tcp"), ("ipv4", "udp"), ("ipv6", "tcp")):
            cks = "TCP_CKSUM" if l4 == "tcp" else "UDP_CKSUM"
            port = ("IPV4_CKSUM",) if l3 == "ipv4" else ()
            label = tun.upper()
            add(_t(f"{tun}-{l3}-{l4}", f"{label} {l3.upper()} {l4.upper()}, software checksums",
                   "tunnel", tunnel=tun, l3=l3, l4=l4))
            add(_t(f"{tun}-{l3}-{l4}-cksum",
                   f"{label} {l3.upper()} {l4.upper()}, inner checksums offloaded",
                   "tunnel", port + (cks,), tunnel=tun, l3=l3, l4=l4))
            add(_t(f"{tun}-{l3}-{l4}-outer",
                   f"{label} {l3.upper()} {l4.upper()}, outer checksums offloaded",
                   "tunnel", ("OUTER_IPV4_CKSUM", "OUTER_UDP_CKSUM"), tunnel=tun,
                   l3=l3, l4=l4))
            add(_t(f"{tun}-{l3}-{l4}-tso",
                   f"{label} {l3.upper()} {l4.upper()}, tunnel TSO with all checksums offloaded",
                   "tunnel", (tso_name, "TCP_TSO", "TCP_CKSUM", "OUTER_IPV4_CKSUM",
                              "OUTER_UDP_CKSUM") + port,
                   tunnel=tun, l3=l3, l4="tcp", payload_len=0))
    add(_t("gre-ipv4-tcp", "GRE IPv4 TCP, software checksums", "tunnel",
           tunnel="gre", l4="tcp"))
    add(_t("gre-ipv4-tcp-cksum", "GRE IPv4 TCP, inner checksums offloaded",
           "tunnel", ("IPV4_CKSUM", "TCP_CKSUM"), tunnel="gre", l4="tcp"))
    add(_t("ipip-ipv4-tcp", "IP-in-IP IPv4 TCP, software checksums", "tunnel",
           tunnel="ipip", l4="tcp"))
    add(_t("ipip-ipv4-tcp-cksum", "IP-in-IP IPv4 TCP, inner checksums offloaded",
           "tunnel", ("IPV4_CKSUM", "TCP_CKSUM"), tunnel="ipip", l4="tcp"))
    add(_t("ipip-ipv4-udp-cksum", "IP-in-IP IPv4 UDP, inner checksums offloaded",
           "tunnel", ("IPV4_CKSUM", "UDP_CKSUM"), tunnel="ipip", l4="udp"))
    add(_t("ipip-ipv4-tcp-outer", "IP-in-IP IPv4 TCP, outer and inner checksums offloaded",
           "tunnel", ("OUTER_IPV4_CKSUM", "IPV4_CKSUM", "TCP_CKSUM"),
           tunnel="ipip", l4="tcp"))
    add(_t("gtpu-ipv4-tcp", "GTP-U IPv4 TCP, software checksums", "tunnel",
           tunnel="gtpu", l4="tcp"))
    add(_t("gtpu-ipv4-tcp-cksum", "GTP-U IPv4 TCP, inner checksums offloaded",
           "tunnel", ("IPV4_CKSUM", "TCP_CKSUM"), tunnel="gtpu", l4="tcp"))

    # ---- MPLS / PPPoE --------------------------------------------------------
    for l3, l4, cks in (("ipv4", "tcp", "TCP_CKSUM"), ("ipv6", "udp", "UDP_CKSUM")):
        port = ("IPV4_CKSUM",) if l3 == "ipv4" else ()
        add(_t(f"mpls-{l3}-{l4}", f"MPLS {l3.upper()} {l4.upper()}", "mpls",
               l2="mpls", l3=l3, l4=l4))
        add(_t(f"mpls-{l3}-{l4}-cksum",
               f"MPLS {l3.upper()} {l4.upper()}, checksums offloaded", "mpls",
               port + (cks,), l2="mpls", l3=l3, l4=l4))
        add(_t(f"pppoe-{l3}-{l4}", f"PPPoE {l3.upper()} {l4.upper()}", "pppoe",
               l2="pppoe", l3=l3, l4=l4))
        add(_t(f"pppoe-{l3}-{l4}-cksum",
               f"PPPoE {l3.upper()} {l4.upper()}, checksums offloaded", "pppoe",
               port + (cks,), l2="pppoe", l3=l3, l4=l4))

    # ---- jumbo ----------------------------------------------------------------
    add(_t("jumbo-ipv4-tcp", "Jumbo IPv4 TCP, software checksums", "jumbo",
           l4="tcp", payload_len=8900))
    add(_t("jumbo-ipv4-tcp-cksum", "Jumbo IPv4 TCP, checksums offloaded", "jumbo",
           ("IPV4_CKSUM", "TCP_CKSUM"), l4="tcp", payload_len=8900))
    add(_t("jumbo-ipv4-udp", "Jumbo IPv4 UDP, software checksums", "jumbo",
           l4="udp", payload_len=8900))
    add(_t("jumbo-ipv6-udp-cksum", "Jumbo IPv6 UDP, checksum offloaded", "jumbo",
           ("UDP_CKSUM",), l3="ipv6", l4="udp", payload_len=8900))
    add(_t("jumbo-ipv4-tcp-tso", "Jumbo IPv4 TCP with TSO", "jumbo",
           ("TCP_TSO", "TCP_CKSUM", "IPV4_CKSUM"), l4="tcp", payload_len=8900))

    # ---- TSO / UDP segmentation ------------------------------------------------
    # the non-offloaded counterparts: the same large packet sent as one frame
    add(_t("ipv4-tcp-large", "Large IPv4 TCP sent as one frame, software checksums",
           "tso", l4="tcp", payload_len=3 * 1460 + 7))
    add(_t("ipv6-tcp-large", "Large IPv6 TCP sent as one frame, software checksums",
           "tso", l3="ipv6", l4="tcp", payload_len=3 * 1440 + 7))
    add(_t("ipv4-tcp-tso", "IPv4 TCP with TSO", "tso",
           ("TCP_TSO", "TCP_CKSUM", "IPV4_CKSUM"), l4="tcp", payload_len=0))
    add(_t("ipv6-tcp-tso", "IPv6 TCP with TSO", "tso",
           ("TCP_TSO", "TCP_CKSUM"), l3="ipv6", l4="tcp", payload_len=0))
    add(_t("vlan-insert-ipv4-tcp-tso", "IPv4 TCP with TSO, the PMD inserts the VLAN tag",
           "tso", ("VLAN_INSERT", "TCP_TSO", "TCP_CKSUM", "IPV4_CKSUM"), l4="tcp",
           payload_len=0))
    add(_t("ipv4-udp-large", "Large IPv4 UDP sent as one frame, software checksums",
           "uso", l4="udp", payload_len=4400))
    add(_t("ipv6-udp-large", "Large IPv6 UDP sent as one frame, software checksums",
           "uso", l3="ipv6", l4="udp", payload_len=4400))
    add(_t("ipv4-udp-seg", "IPv4 UDP with segmentation offload", "uso",
           ("UDP_TSO", "UDP_CKSUM", "IPV4_CKSUM"), l4="udp", payload_len=0))
    add(_t("ipv6-udp-seg", "IPv6 UDP with segmentation offload", "uso",
           ("UDP_TSO", "UDP_CKSUM"), l3="ipv6", l4="udp", payload_len=0))
    return T


TEMPLATES: dict = _register()


def _resolve(template) -> Template:
    if isinstance(template, Template):
        return template
    try:
        return TEMPLATES[template]
    except KeyError:
        raise KeyError(f"unknown template {template!r}") from None


def templates_for(caps: PortCaps | None = None, profile=None) -> list:
    """The templates a PMD can run, in registration order."""
    return [t for t in TEMPLATES.values() if _supported(t, caps, profile)[0]]


def _supported(t: Template, caps: PortCaps | None, profile) -> tuple:
    """(ok, reason) for a template against a PMD's capabilities."""
    if caps is not None:
        abi = caps.abi
        for name in t.offloads:
            bit = abi.tx_offload.get(name)
            if bit is None or not (caps.tx_offload_capa & bit):
                return False, f"the PMD does not support the {name} offload"
    if profile is not None and t.tunnel and t.offloads:
        accepted = getattr(profile, "tx_tunnel_types", None)
        if accepted is not None and t.tunnel.upper() not in accepted:
            return False, f"the PMD rejects the {t.tunnel.upper()} tunnel type for offload"
    return True, ""


def _check_supported(t: Template, caps: PortCaps | None, profile) -> None:
    ok, reason = _supported(t, caps, profile)
    if not ok:
        raise UnsupportedTemplate(f"{t.name}: {reason}")


def _mss(t: Template) -> int:
    """A sensible segmentation size for a TSO / USO template.

    The outer L3 packet must fit in a 1500-byte MTU, so the segment size is
    1500 minus every header between the outer IP header and the payload.
    """
    overhead = 20 if t.l3 == "ipv4" else 40
    overhead += 20 if t.l4 == "tcp" else 8
    if t.l2 == "mpls":
        overhead += 8
    if t.l2 == "pppoe":
        overhead += 8
    if t.inserts_vlan:
        overhead += 4 * (2 if "QINQ_INSERT" in t.offloads else 1)
    if t.tunnel:
        overhead += 20 if t.tunnel_l3 == "ipv4" else 40
        if t.tunnel in ("vxlan", "geneve", "gtpu"):
            overhead += 8
        if t.tunnel == "vxlan":
            overhead += 8
        if t.tunnel == "geneve":
            overhead += 16
        if t.tunnel == "gre":
            overhead += 8
        if t.tunnel != "gtpu":
            overhead += 14          # inner Ethernet header
    return max(1500 - overhead, 64)


def _default_payload_len(t: Template) -> int:
    if t.is_tso:
        return t.payload_len if t.payload_len > 0 else 3 * _mss(t) + 7
    return t.payload_len


def _rand_mac(rng: random.Random) -> str:
    return "02:%02x:%02x:%02x:%02x:%02x" % tuple(rng.randrange(256) for _ in range(5))


def _rand_ip(rng: random.Random, v6: bool) -> str:
    if v6:
        return f"2001:db8::{rng.randrange(1, 0xFFFF):x}"
    return f"192.0.2.{rng.randrange(1, 255)}"


@dataclass(frozen=True)
class _Layers:
    """Lengths of the headers of one (inner or only) frame."""

    l2_len: int
    l3_len: int
    l4_len: int
    eth_type: int
    ip_proto: int
    payload_off: int        # relative to the start of this frame
    vlan_tags: int


def _build_l4(t: Template, rng: random.Random, payload: bytes, sport: int,
              dport: int, src, dst, tso: bool) -> tuple:
    """L4 bytes (payload included), the L4 header length and the offset of the
    tag within the L4 bytes."""
    if t.l4 == "tcp":
        flags = pk.TCP_ACK | pk.TCP_PSH
        hdr = pk.tcp(sport, dport, seq=rng.getrandbits(32), ack=rng.getrandbits(32),
                     flags=flags, window=rng.choice((65535, 32768, 8192)),
                     options=t.tcp_options)
        return hdr + payload, len(hdr), len(hdr)
    if t.l4 == "udp":
        hdr = pk.udp(sport, dport, len(payload))
        return hdr + payload, len(hdr), len(hdr)
    if t.l4 == "sctp":
        chunk = pk.sctp_data(rng.getrandbits(32), rng.randrange(4), rng.randrange(64),
                             0, payload)
        pkt = pk.sctp(sport, dport, vtag=rng.getrandbits(32), chunks=chunk)
        return pkt, 12, 12 + 16
    if t.l4 == "icmp":
        pkt = pk.icmp(8, 0, rng.randrange(65536), rng.randrange(65536), payload)
        return pkt, 8, 8
    if t.l4 == "icmpv6":
        pkt = pk.icmpv6(src, dst, 128, 0, rng.randrange(65536), rng.randrange(65536),
                        payload)
        return pkt, 8, 8
    return payload, 0, 0


def _build_frame(t: Template, rng: random.Random, payload: bytes, *,
                 with_l2: bool = True, l4_offload: bool = False,
                 dst_mac: str | None = None, src_mac: str | None = None) -> tuple:
    """Build one frame (L2 + L3 + L4 + payload). Returns (bytes, _Layers).

    ``with_l2=False`` leaves out the link header, for tunnels that carry an
    IP packet directly (IP-in-IP, GTP-U). ``l4_offload`` leaves the TCP / UDP
    checksum for the PMD to complete (the field is set later by
    :func:`pmdfuzz.gen.packet.prepare_offload`); otherwise it is computed
    here.
    """
    v6 = t.l3 == "ipv6"
    dst_mac = dst_mac or _rand_mac(rng)
    src_mac = src_mac or _rand_mac(rng)
    sport = rng.randrange(1024, 65536)
    # never a tunnel port: a plain UDP packet to 4789 / 6081 / 2152 reads
    # as a tunnel to every dissector, this one included
    dport = rng.choice((80, 443, 53, 8080, 1234, 8443, 500, 1194))
    if t.l3 == "arp":
        body = pk.arp(1, src_mac, _rand_ip(rng, False), "00:00:00:00:00:00",
                      _rand_ip(rng, False))
        l2 = pk.ether(dst_mac, src_mac, ETH_P_ARP) if with_l2 else b""
        frame = l2 + body + payload
        return frame, _Layers(len(l2), len(body), 0, ETH_P_ARP, 0,
                              len(l2) + len(body), 0)

    src = _rand_ip(rng, v6)
    dst = _rand_ip(rng, v6)
    l4, l4_len, tag_delta = _build_l4(t, rng, payload, sport, dport, src, dst, t.is_tso)
    if not l4_offload and t.l4 == "tcp":
        l4 = pk.set_u16(l4, 16, pk.tcp_checksum(src, dst, l4))
    elif not l4_offload and t.l4 == "udp":
        l4 = pk.set_u16(l4, 6, pk.udp_checksum(src, dst, l4))
    proto = _L4_PROTO[t.l4]
    if v6:
        ext = b""
        nxt = proto
        for i in range(t.ext_headers):
            kind = pk.IPV6_DEST_OPTS if i == 0 else pk.IPV6_HOP_BY_HOP
            ext = pk.ipv6_ext(nxt, kind, bytes(rng.randrange(256) for _ in range(4))) + ext
            nxt = kind
        l3 = pk.ipv6(src, dst, nxt, len(ext) + len(l4), hop=rng.choice((64, 128, 255)))
        l3 = l3 + ext
        eth_type = ETH_P_IPV6
    else:
        l3 = pk.ipv4(src, dst, proto, len(l4), ttl=rng.choice((64, 128, 255)),
                     ident=rng.getrandbits(16), flags_frag=pk.ipv4_flags_frag(df=True),
                     options=t.ip_options)
        eth_type = ETH_P_IP

    tags = 0
    if t.l2 == "vlan" and not t.inserts_vlan:
        # pk.vlan() carries its own TPID, so the Ethernet header stops after
        # the addresses
        l2 = pk.ether(dst_mac, src_mac, ETH_P_VLAN)[:12] + pk.vlan(t.vlan_tci) \
            + struct.pack("!H", eth_type)
        tags = 1
    elif t.l2 == "qinq" and not t.inserts_vlan:
        l2 = pk.ether(dst_mac, src_mac, ETH_P_QINQ)[:12] \
            + pk.vlan(t.outer_vlan_tci, ETH_P_QINQ) \
            + pk.vlan(t.vlan_tci, ETH_P_VLAN) + struct.pack("!H", eth_type)
        tags = 2
    elif t.l2 == "mpls":
        l2 = pk.ether(dst_mac, src_mac, ETH_P_MPLS_UC) \
            + pk.mpls(rng.randrange(1 << 20), tc=rng.randrange(8), s=0) \
            + pk.mpls(rng.randrange(1 << 20), tc=rng.randrange(8), s=1)
    elif t.l2 == "pppoe":
        ppp = pk.PPP_IPV6 if v6 else pk.PPP_IPV4
        l2 = pk.ether(dst_mac, src_mac, ETH_P_PPPOE_SES) \
            + pk.pppoe(rng.randrange(1, 65536), ppp, len(l3) + len(l4))
    else:
        l2 = pk.ether(dst_mac, src_mac, eth_type)
    if not with_l2:
        l2 = b""
    frame = l2 + l3 + l4
    layers = _Layers(len(l2), len(l3), l4_len, eth_type, proto,
                     len(l2) + len(l3) + tag_delta, tags)
    return frame, layers


@dataclass(frozen=True)
class _Outer:
    """Lengths of a tunnel's outer headers."""

    l2_len: int
    l3_len: int
    l4_len: int            # the outer L4 header alone (UDP or GRE), 0 for IP-in-IP
    tunnel_len: int        # the tunnel header itself (VXLAN, GENEVE, GTP-U)
    eth_type: int

    @property
    def l4_total(self) -> int:
        return self.l4_len + self.tunnel_len


def _build_outer(t: Template, rng: random.Random, inner: bytes, inner_l: _Layers,
                 outer_cksum_offload: bool) -> tuple:
    """Outer headers of a tunnel. Returns (bytes, _Outer)."""
    v6 = t.tunnel_l3 == "ipv6"
    src = _rand_ip(rng, v6)
    dst = _rand_ip(rng, v6)
    l2 = pk.ether(_rand_mac(rng), _rand_mac(rng), ETH_P_IPV6 if v6 else ETH_P_IP)
    inner_type = ETH_P_TEB if t.tunnel != "gtpu" else inner_l.eth_type
    tunnel_hdr = b""
    if t.tunnel in ("vxlan", "geneve", "gtpu"):
        dport = _TUNNEL_PORT[t.tunnel]
        if t.tunnel == "vxlan":
            tunnel_hdr = pk.vxlan(t.vni)
        elif t.tunnel == "geneve":
            tunnel_hdr = pk.geneve(t.vni, inner_type,
                                   pk.geneve_option(0x0102, 1, b"\x00\x01\x02\x03"))
        else:
            tunnel_hdr = pk.gtp_u(rng.getrandbits(32), len(inner))
        udp = pk.udp(rng.randrange(1024, 65536), dport, len(tunnel_hdr) + len(inner))
        if not outer_cksum_offload:
            csum = pk.udp_checksum(src, dst, udp + tunnel_hdr + inner)
            udp = pk.set_u16(udp, 6, csum)
        l4 = udp + tunnel_hdr
        proto = IPPROTO_UDP
    elif t.tunnel == "gre":
        tunnel_hdr = pk.gre(inner_type, key=rng.getrandbits(32))
        l4 = tunnel_hdr
        proto = IPPROTO_GRE
    else:   # ipip
        l4 = b""
        proto = IPV6_IN_IP if v6 else IPPROTO_IPIP
    if v6:
        l3 = pk.ipv6(src, dst, proto, len(l4) + len(inner))
    else:
        l3 = pk.ipv4(src, dst, proto, len(l4) + len(inner), ttl=64,
                     ident=rng.getrandbits(16), flags_frag=pk.ipv4_flags_frag(df=True))
    # GRE and IP-in-IP have no separate tunnel header: what follows the outer
    # IP header is the whole encapsulation
    tunnel_only = 0 if t.tunnel in ("gre", "ipip") else len(tunnel_hdr)
    outer = _Outer(len(l2), len(l3), len(l4) - tunnel_only, tunnel_only,
                   ETH_P_IPV6 if v6 else ETH_P_IP)
    return l2 + l3 + l4, outer


def _offload_switches(t: Template) -> dict:
    o = set(t.offloads)
    return {
        "ip_cksum": "IPV4_CKSUM" in o,
        "l4_cksum": bool(o & {"TCP_CKSUM", "UDP_CKSUM", "SCTP_CKSUM"}),
        "tso": "TCP_TSO" in o,
        "uso": "UDP_TSO" in o,
        "outer_ip_cksum": "OUTER_IPV4_CKSUM" in o,
        "outer_udp_cksum": "OUTER_UDP_CKSUM" in o,
        "vlan_insert": "VLAN_INSERT" in o,
        "qinq_insert": "QINQ_INSERT" in o,
    }


def _mbuf_flags(t: Template, abi: Abi) -> int:
    names = []
    o = set(t.offloads)
    if "IPV4_CKSUM" in o:
        names += ["TX_IPV4", "TX_IP_CKSUM"]
    if "TCP_CKSUM" in o:
        names.append("TX_TCP_CKSUM")
    if "UDP_CKSUM" in o:
        names.append("TX_UDP_CKSUM")
    if "SCTP_CKSUM" in o:
        names.append("TX_SCTP_CKSUM")
    if "TCP_TSO" in o:
        names.append("TX_TCP_SEG")
    if "UDP_TSO" in o:
        names.append("TX_UDP_SEG")
    if "VLAN_INSERT" in o:
        names.append("TX_VLAN")
    if "QINQ_INSERT" in o:
        names.append("TX_QINQ")
    if "OUTER_IPV4_CKSUM" in o:
        names += ["TX_OUTER_IPV4", "TX_OUTER_IP_CKSUM"]
    if "OUTER_UDP_CKSUM" in o:
        names.append("TX_OUTER_UDP_CKSUM")
    if t.tunnel and o:
        names.append(_TUNNEL_FLAG[t.tunnel])
    return abi.mask("mbuf_tx", names)


def split_segments(data: bytes, header_len: int, segs) -> tuple:
    """Lay ``data`` out as segments. ``header_len`` is where the payload starts."""
    n = len(data)

    def piece(lo: int, hi: int) -> Seg:
        chunk = data[lo:hi]
        return Seg(chunk, P.SegKind.DATA) if chunk else Seg(b"", P.SegKind.EMPTY)

    if segs is None or segs == "single":
        return (Seg(data),)
    if segs == "split":
        return (piece(0, header_len), piece(header_len, n))
    if segs == "zero":
        return (piece(0, header_len), Seg(b"", P.SegKind.EMPTY), piece(header_len, n))
    if segs == "tail-zero":
        return (Seg(data), Seg(b"", P.SegKind.EMPTY))
    if segs == "tiny-first":
        return (piece(0, 1), piece(1, n))
    if segs == "many":
        segs = 16
    if isinstance(segs, int):
        if segs < 1 or segs > P.MAX_SEGS:
            raise ValueError(f"segment count {segs} outside 1..{P.MAX_SEGS}")
        if segs == 1:
            return (Seg(data),)
        rest = n - header_len
        count = segs - 1
        out = [piece(0, header_len)] if rest > 0 else [piece(0, n)]
        if rest <= 0:
            out += [Seg(b"", P.SegKind.EMPTY)] * count
            return tuple(out)
        size = rest // count
        pos = header_len
        for i in range(count):
            end = n if i == count - 1 else pos + size
            out.append(piece(pos, end))
            pos = end
        return tuple(out)
    if isinstance(segs, (list, tuple)):
        if not segs:
            raise ValueError("empty segment list")
        total = sum(int(x) for x in segs)
        if total > n:
            raise ValueError(f"segments cover {total} bytes, the packet has {n}")
        out, pos = [], 0
        for i, size in enumerate(segs):
            size = int(size)
            end = n if i == len(segs) - 1 else pos + size
            out.append(piece(pos, end))
            pos = end
        return tuple(out)
    raise ValueError(f"cannot interpret segs={segs!r}")


_META_FIELDS = {f.name for f in fields(MbufMeta)}


def build_pkt(template, rng: random.Random, *, caps: PortCaps | None = None,
              payload_len: int | None = None, segs=None, overrides: dict | None = None,
              profile=None) -> Pkt:
    """Build one packet from a template.

    ``caps`` restricts the template to what a PMD supports (an unsupported
    template raises :class:`UnsupportedTemplate`); ``profile`` additionally
    applies PMD-specific rules such as accepted tunnel types. ``segs``
    selects the segment layout (see :func:`_split`). ``overrides`` sets
    :class:`MbufMeta` fields after the template has been applied, which is
    how deliberately inconsistent mbufs are made.
    """
    t = _resolve(template)
    _check_supported(t, caps, profile)
    abi = caps.abi if caps is not None else Abi()
    sw = _offload_switches(t)

    if payload_len is None:
        payload_len = _default_payload_len(t)
    payload_len = max(int(payload_len), TAG_LEN)
    payload = rng.randbytes(payload_len)

    frame, layers = _build_frame(t, rng, payload, l4_offload=sw["l4_cksum"],
                                 with_l2=t.tunnel not in ("ipip", "gtpu"))
    if t.tunnel:
        outer, o = _build_outer(
            t, rng, frame, layers, sw["outer_udp_cksum"] or sw["outer_ip_cksum"])
        data = outer + frame
        payload_off = o.l2_len + o.l3_len + o.l4_total + layers.payload_off
        outer_offload = sw["outer_ip_cksum"] or sw["outer_udp_cksum"] or sw["tso"]
        if t.tunnel == "ipip" and t.offloads:
            l2_len, o2, o3 = o.l2_len + o.l3_len, o.l2_len, o.l3_len
        elif t.tunnel in ("vxlan", "geneve") and outer_offload:
            l2_len, o2, o3 = o.l4_total + layers.l2_len, o.l2_len, o.l3_len
        elif t.offloads:
            # inner checksum offload only: the PMD wants the whole outer stack
            # plus the inner L2 header in l2_len
            l2_len, o2, o3 = o.l2_len + o.l3_len + o.l4_total + layers.l2_len, 0, 0
        else:
            l2_len, o2, o3 = o.l2_len, 0, 0
        if t.offloads:
            l3_len, l4_len = layers.l3_len, layers.l4_len
        else:
            l3_len, l4_len = o.l3_len, o.l4_len
        truth = Truth(l2_len=l2_len, l3_len=l3_len, l4_len=l4_len,
                      outer_l2_len=o2, outer_l3_len=o3,
                      eth_type=layers.eth_type, ip_proto=layers.ip_proto,
                      outer_eth_type=o.eth_type, payload_off=payload_off,
                      vlan_tags=layers.vlan_tags, template=t.name)
    else:
        data = frame
        truth = Truth(l2_len=layers.l2_len, l3_len=layers.l3_len, l4_len=layers.l4_len,
                      eth_type=layers.eth_type, ip_proto=layers.ip_proto,
                      payload_off=layers.payload_off, vlan_tags=layers.vlan_tags,
                      template=t.name)

    flags = _mbuf_flags(t, abi)
    if sw["ip_cksum"] or sw["l4_cksum"] or sw["outer_ip_cksum"] or sw["outer_udp_cksum"]:
        data = pk.prepare_offload(
            data, pk.parse_frame(data), ip_checksum=sw["ip_cksum"],
            l4_checksum=sw["l4_cksum"], outer_ip_checksum=sw["outer_ip_cksum"],
            outer_udp_checksum=sw["outer_udp_cksum"])

    tso_segsz = _mss(t) if (sw["tso"] or sw["uso"]) else 0
    meta = MbufMeta(ol_flags=flags, l2_len=truth.l2_len, l3_len=truth.l3_len,
                    l4_len=truth.l4_len, tso_segsz=tso_segsz,
                    outer_l2_len=truth.outer_l2_len, outer_l3_len=truth.outer_l3_len,
                    vlan_tci=t.vlan_tci if sw["vlan_insert"] else 0)
    if overrides:
        unknown = set(overrides) - _META_FIELDS
        if unknown:
            raise KeyError(f"not MbufMeta fields: {sorted(unknown)}")
        meta = replace(meta, **overrides)
    seg_list = split_segments(data, truth.payload_off, segs)
    return Pkt(segs=seg_list, meta=meta, tag_off=truth.payload_off, truth=truth)


def port_cfg_for(pkt: Pkt, caps: PortCaps | None = None, base: PortCfg | None = None,
                 rx: bool = True) -> PortCfg:
    """A port configuration that makes ``pkt`` a valid thing to send.

    The TX offloads are exactly the ones the mbuf flags ask for (plus
    ``MULTI_SEGS`` for a chain), clipped to what the PMD supports; the MTU is
    raised when the packet does not fit. RX offloads get a sensible default
    set so that receivers report checksum and VLAN results.
    """
    abi = caps.abi if caps is not None else Abi()
    cfg = base or PortCfg()
    wanted = port_offloads_for(pkt.meta.ol_flags, abi)
    if pkt.n_segs > 1:
        wanted.add("MULTI_SEGS")
    tx = abi.mask("tx_offload", sorted(wanted))
    rx_mask = cfg.rx_offloads
    if rx:
        rx_mask = abi.mask("rx_offload", _DEFAULT_RX_OFFLOADS)
    if caps is not None:
        tx &= caps.tx_offload_capa
        rx_mask &= caps.rx_offload_capa
    need = max(68, pkt.pkt_len - 14)
    mtu = cfg.mtu
    if need > mtu:
        mtu = min(need, 9600)
    if caps is not None:
        mtu = min(mtu, caps.max_mtu)
    return replace(cfg, tx_offloads=tx, rx_offloads=rx_mask, mtu=mtu)


def set_eth_addresses(pkt: Pkt, dst=None, src=None) -> Pkt:
    """A copy of ``pkt`` with the Ethernet addresses of its first segment
    rewritten (text or 6 raw bytes)."""
    first = pkt.segs[0]
    data = bytearray(first.payload)
    if len(data) < 12:
        return pkt
    if dst is not None:
        data[0:6] = pk.mac_bytes(dst)
    if src is not None:
        data[6:12] = pk.mac_bytes(src)
    segs = (first.with_(payload=bytes(data)),) + tuple(pkt.segs[1:])
    return pkt.with_(segs=segs)


def describe(t: Template) -> str:
    off = ", ".join(t.offloads) if t.offloads else "no offload"
    return f"{t.name:<34} {t.kind:<7} {off:<60} {t.description}"
