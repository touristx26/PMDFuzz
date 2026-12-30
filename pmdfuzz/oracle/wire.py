"""Reference model of what the PMD puts on the wire for one mbuf.

``predict_wire`` answers "given these mbuf bytes and these offload flags,
which frames should leave the NIC?". It is the yardstick the receiving side
is compared against, so it models what the hardware does, not what a correct
sender would have done:

- no offload: the segment bytes, unchanged
- ``TX_IP_CKSUM``: the IPv4 header checksum is completed
- ``TX_TCP_CKSUM`` / ``TX_UDP_CKSUM`` / ``TX_SCTP_CKSUM``: the L4 checksum is
  completed. The PMD writes the pseudo-header checksum into the L4 field and
  the hardware finishes the job, so the frame carries the correct checksum
  whatever the application left in the field
- ``TX_TCP_SEG`` / ``TX_UDP_SEG``: one frame per ``tso_segsz`` chunk of
  payload, with per-frame lengths, TCP sequence numbers and checksums
- ``TX_VLAN`` / ``TX_QINQ``: the tags are inserted after the source address
- outer checksum offloads: the outer IPv4 / UDP checksum is completed

It returns ``None`` whenever it cannot predict the result: a flag the port
does not have enabled, a tunnel type (the device builds the outer headers),
malformed or inconsistent lengths, or anything that raises while parsing.
Malformed input never raises; it yields ``None``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from ..abi import Abi
from ..abi import dpdk_24_11 as K
from ..model import Pkt, PortCaps, PortCfg

ETH_HDR_LEN = 14
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)
TPID_C = 0x8100          # customer tag, inserted for RTE_MBUF_F_TX_VLAN
TPID_S = 0x88A8          # service tag, outer tag of a QinQ insertion
MIN_FRAME = 60           # bytes on the wire without FCS

TCP_FIN = 0x01
TCP_PSH = 0x08
IPV6_EXT_HEADERS = (0, 43, 44, 60, 51)   # hop-by-hop, routing, fragment, dest, AH
UDP_VXLAN = 4789
UDP_GENEVE = 6081
UDP_VXLAN_GPE = 4790


# ---- checksums -------------------------------------------------------------

def _sum16(data: bytes, acc: int = 0) -> int:
    """One's complement sum of 16-bit big-endian words, folded to 16 bits."""
    if len(data) & 1:
        data = data + b"\x00"
    s = acc
    for (word,) in struct.iter_unpack(">H", data):
        s += word
        s = (s & 0xFFFF) + (s >> 16)
    return s


def _fold(s: int) -> int:
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def ipv4_checksum(header: bytes) -> int:
    """Header checksum of an IPv4 header (the checksum field itself is ignored)."""
    if len(header) < 20:
        raise ValueError("IPv4 header too short")
    zeroed = header[:10] + b"\x00\x00" + header[12:]
    return (~_fold(_sum16(zeroed))) & 0xFFFF


def pseudo_header(src: bytes, dst: bytes, proto: int, length: int) -> bytes:
    if len(src) == 4 and len(dst) == 4:
        return src + dst + bytes((0, proto)) + struct.pack(">H", length)
    return src + dst + struct.pack(">I", length) + b"\x00\x00\x00" + bytes((proto,))


def l4_checksum(pseudo: bytes, segment: bytes) -> int:
    """One's complement checksum of the pseudo header plus the segment."""
    return (~_fold(_sum16(segment) + _sum16(pseudo))) & 0xFFFF


_CRC32C_TABLE: list[int] = []


def crc32c(data: bytes, crc: int = 0xFFFFFFFF) -> int:
    """CRC-32c (Castagnoli), reflected, without the final complement."""
    if not _CRC32C_TABLE:
        for i in range(256):
            c = i
            for _ in range(8):
                c = (c >> 1) ^ (0x82F63B78 if c & 1 else 0)
            _CRC32C_TABLE.append(c)
    for b in data:
        crc = (crc >> 8) ^ _CRC32C_TABLE[(crc ^ b) & 0xFF]
    return crc


def sctp_checksum(packet: bytes) -> int:
    """SCTP checksum field value: complemented CRC-32c, stored little endian."""
    if len(packet) < 12:
        raise ValueError("SCTP packet too short")
    zeroed = packet[:8] + b"\x00\x00\x00\x00" + packet[12:]
    return (~crc32c(zeroed)) & 0xFFFFFFFF


# ---- packet structure ------------------------------------------------------

@dataclass
class L3:
    kind: str            # "ipv4" | "ipv6"
    off: int
    length: int          # header length including extension headers
    proto: int
    total_len: int       # value of total_length (IPv4) / payload_len (IPv6)
    src: bytes
    dst: bytes

    @property
    def payload_len(self) -> int:
        """Length the header says its payload has."""
        return self.total_len - (self.length if self.kind == "ipv4" else self.length - 40)


@dataclass
class Stack:
    """One L2/L3/L4 stack: the packet itself, or the outer packet of a tunnel."""

    l2_off: int
    l2_len: int
    l3: L3 | None
    l4_off: int
    l4_len: int
    l4_proto: int
    tunnel: str | None = None      # what follows the L4 of this stack, if anything

    @property
    def payload_off(self) -> int:
        return self.l4_off + self.l4_len

    @property
    def end(self) -> int:
        """Where this stack ends (start of the inner packet or of the payload)."""
        return self.payload_off


def _be16(data: bytes, off: int) -> int:
    return (data[off] << 8) | data[off + 1]


def _parse_l2(data: bytes, off: int):
    if len(data) < off + ETH_HDR_LEN:
        return None
    ethertype = _be16(data, off + 12)
    p = off + ETH_HDR_LEN
    while ethertype in VLAN_TPIDS:
        if len(data) < p + 4:
            return None
        ethertype = _be16(data, p + 2)
        p += 4
    return ethertype, p - off


def _parse_l3(data: bytes, off: int, ethertype: int):
    if ethertype == K.ETH_P_IP:
        if len(data) < off + 20 or (data[off] >> 4) != 4:
            return None
        ihl = (data[off] & 0x0F) * 4
        if ihl < 20 or len(data) < off + ihl:
            return None
        return L3("ipv4", off, ihl, data[off + 9], _be16(data, off + 2),
                  data[off + 12:off + 16], data[off + 16:off + 20])
    if ethertype == K.ETH_P_IPV6:
        if len(data) < off + 40 or (data[off] >> 4) != 6:
            return None
        nxt = data[off + 6]
        p = off + 40
        length = 40
        for _ in range(8):
            if nxt not in IPV6_EXT_HEADERS:
                break
            if len(data) < p + 2:
                return None
            if nxt == 44:
                hlen = 8
            elif nxt == 51:
                hlen = (data[p + 1] + 2) * 4
            else:
                hlen = (data[p + 1] + 1) * 8
            if hlen <= 0 or len(data) < p + hlen:
                return None
            nxt = data[p]
            p += hlen
            length += hlen
        return L3("ipv6", off, length, nxt, _be16(data, off + 4),
                  data[off + 8:off + 24], data[off + 24:off + 40])
    return None


def _l4_header_len(data: bytes, off: int, proto: int):
    if proto == K.IPPROTO_TCP:
        if len(data) < off + 20:
            return None
        doff = (data[off + 12] >> 4) * 4
        return doff if doff >= 20 else None
    if proto == K.IPPROTO_UDP:
        return 8 if len(data) >= off + 8 else None
    if proto == K.IPPROTO_SCTP:
        return 12 if len(data) >= off + 12 else None
    if proto in (K.IPPROTO_ICMP, K.IPPROTO_ICMPV6):
        return 8 if len(data) >= off + 8 else None
    return None


def _tunnel_after(data: bytes, l4_off: int, proto: int):
    """(tunnel name, offset of the inner packet, inner ethertype) or None."""
    if proto == K.IPPROTO_UDP:
        if len(data) < l4_off + 8:
            return None
        dport = _be16(data, l4_off + 2)
        inner = l4_off + 8
        if dport == UDP_VXLAN:
            return "vxlan", inner + 8, None
        if dport == UDP_VXLAN_GPE:
            return "vxlan_gpe", inner + 8, None
        if dport == UDP_GENEVE:
            if len(data) < inner + 8:
                return None
            return "geneve", inner + 8 + (data[inner + 1] & 0x3F) * 4, None
        return None
    if proto == K.IPPROTO_GRE:
        if len(data) < l4_off + 4:
            return None
        flags = _be16(data, l4_off)
        protocol = _be16(data, l4_off + 2)
        p = l4_off + 4
        if flags & 0x8000:
            p += 4
        if flags & 0x2000:
            p += 4
        if flags & 0x1000:
            p += 4
        if len(data) < p:
            return None
        if protocol == 0x6558:
            return "gre", p, None
        if protocol in (K.ETH_P_IP, K.ETH_P_IPV6):
            return "gre", p, protocol
        return None
    if proto == K.IPPROTO_IPIP:
        return "ipip", l4_off, K.ETH_P_IP
    if proto == 41:
        return "ip6ip", l4_off, K.ETH_P_IPV6
    return None


def _parse_stack(data: bytes, off: int, ethertype: int | None) -> Stack | None:
    l2_off = off
    if ethertype is None:
        parsed = _parse_l2(data, off)
        if parsed is None:
            return None
        ethertype, l2_len = parsed
    else:
        l2_len = 0
    l3 = _parse_l3(data, off + l2_len, ethertype)
    if l3 is None:
        return Stack(l2_off, l2_len, None, off + l2_len, 0, 0)
    l4_off = l3.off + l3.length
    # Tunnels are recognised before the L4 header is measured: IP-in-IP has
    # no L4 header of its own, and GRE is not a header this module knows.
    tunnel = _tunnel_after(data, l4_off, l3.proto)
    l4_len = _l4_header_len(data, l4_off, l3.proto)
    if l4_len is None:
        l4_len = 0 if tunnel is None else tunnel[1] - l4_off
    return Stack(l2_off, l2_len, l3, l4_off, l4_len, l3.proto,
                 tunnel[0] if tunnel else None)


def parse_packet(data: bytes) -> tuple[Stack, Stack | None] | None:
    """Parse ``data`` into (inner stack, outer stack or None).

    The inner stack is the one the mbuf's l2_len / l3_len / l4_len describe.
    Returns None when the bytes do not start with an Ethernet header.
    """
    first = _parse_stack(data, 0, None)
    if first is None:
        return None
    if first.tunnel is None:
        return first, None
    tunnel = _tunnel_after(data, first.l4_off, first.l4_proto)
    if tunnel is None:
        return first, None
    _name, inner_off, inner_ethertype = tunnel
    inner = _parse_stack(data, inner_off, inner_ethertype)
    if inner is None:
        return None
    return inner, first


# ---- predictions -----------------------------------------------------------

@dataclass
class WireFrame:
    """One frame as it should appear on the wire."""

    data: bytes
    tag_off: int | None = None      # where the 16 tag bytes sit in this frame
    dont_care: tuple = ()           # (offset, length) ranges the hardware may fill freely


@dataclass
class WirePrediction:
    frames: list[WireFrame]
    inserted: int = 0               # bytes of VLAN tags inserted at the front
    notes: list[str] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.frames)

    @property
    def data(self) -> list[bytes]:
        return [f.data for f in self.frames]


@dataclass
class _Offloads:
    ip_cksum: bool = False
    tcp_cksum: bool = False
    udp_cksum: bool = False
    sctp_cksum: bool = False
    tso: bool = False
    uso: bool = False
    vlan: bool = False
    qinq: bool = False
    outer_ip_cksum: bool = False
    outer_udp_cksum: bool = False


def _effective_offloads(flags: int, cfg: PortCfg, caps: PortCaps | None,
                        abi: Abi) -> _Offloads | None:
    """Which requested offloads the port will really perform.

    None when a flag is requested that the port does not have enabled or the
    PMD does not support: the outcome is then not predictable.
    """
    t = abi.mbuf_tx
    port = abi.tx_offload
    off = _Offloads()

    def enabled(name: str) -> bool:
        bit = port.get(name)
        if bit is None or not (cfg.tx_offloads & bit):
            return False
        if caps is not None and not (caps.tx_offload_capa & bit):
            return False
        return True

    def requested(flag: str, port_name: str) -> bool | None:
        if not (flags & t[flag]):
            return False
        return True if enabled(port_name) else None

    for flag, port_name, attr in (
        ("TX_IP_CKSUM", "IPV4_CKSUM", "ip_cksum"),
        ("TX_TCP_SEG", "TCP_TSO", "tso"),
        ("TX_UDP_SEG", "UDP_TSO", "uso"),
        ("TX_VLAN", "VLAN_INSERT", "vlan"),
        ("TX_QINQ", "QINQ_INSERT", "qinq"),
        ("TX_OUTER_IP_CKSUM", "OUTER_IPV4_CKSUM", "outer_ip_cksum"),
        ("TX_OUTER_UDP_CKSUM", "OUTER_UDP_CKSUM", "outer_udp_cksum"),
    ):
        value = requested(flag, port_name)
        if value is None:
            return None
        setattr(off, attr, value)

    l4 = flags & t["TX_L4_MASK"]
    if l4 == t["TX_TCP_CKSUM"]:
        if not enabled("TCP_CKSUM"):
            return None
        off.tcp_cksum = True
    elif l4 == t["TX_UDP_CKSUM"]:
        if not enabled("UDP_CKSUM"):
            return None
        off.udp_cksum = True
    elif l4 == t["TX_SCTP_CKSUM"]:
        if not enabled("SCTP_CKSUM"):
            return None
        off.sctp_cksum = True
    elif l4 != 0:
        return None

    if flags & (t["TX_SEC_OFFLOAD"] | t["TX_MACSEC"] | t["TX_IEEE1588_TMST"]):
        return None
    if (flags & t["TX_IPV4"]) and (flags & t["TX_IPV6"]):
        return None
    return off


def _lengths_consistent(data: bytes, inner: Stack, outer: Stack | None,
                        off: _Offloads) -> bool:
    """Do the length fields agree with the bytes and with each other?"""
    for stack in (inner, outer):
        if stack is None or stack.l3 is None or stack.l4_len == 0:
            continue
        is_outer = stack is outer
        seg_len = len(data) - stack.l4_off
        l3 = stack.l3
        if off.tso or off.uso:
            if is_outer:
                return False
            payload = len(data) - stack.payload_off
            want = stack.l4_len + payload
            if l3.kind == "ipv4":
                if l3.total_len != l3.length + want:
                    return False
            elif l3.payload_len != want:
                return False
            if off.uso and _be16(data, stack.l4_off + 4) != want:
                return False
            continue
        if l3.kind == "ipv4":
            if l3.total_len != len(data) - l3.off:
                return False
        elif l3.payload_len != len(data) - l3.off - 40:
            return False
        if stack.l4_proto == K.IPPROTO_UDP and _be16(data, stack.l4_off + 4) != seg_len:
            return False
    return True


def _complete_checksums(data: bytes, inner: Stack, outer: Stack | None,
                        off: _Offloads) -> bytes:
    out = bytearray(data)
    if off.outer_ip_cksum and outer is not None and outer.l3 is not None \
            and outer.l3.kind == "ipv4":
        l3 = outer.l3
        struct.pack_into(">H", out, l3.off + 10,
                         ipv4_checksum(bytes(out[l3.off:l3.off + l3.length])))
    if off.outer_udp_cksum and outer is not None and outer.l3 is not None \
            and outer.l4_proto == K.IPPROTO_UDP:
        _write_udp_checksum(out, outer)
    l3 = inner.l3
    if l3 is None:
        return bytes(out)
    if off.ip_cksum and l3.kind == "ipv4":
        struct.pack_into(">H", out, l3.off + 10,
                         ipv4_checksum(bytes(out[l3.off:l3.off + l3.length])))
    if inner.l4_len == 0:
        return bytes(out)
    segment = bytes(out[inner.l4_off:])
    pseudo = pseudo_header(l3.src, l3.dst, inner.l4_proto, len(segment))
    if off.tcp_cksum and inner.l4_proto == K.IPPROTO_TCP:
        struct.pack_into(">H", out, inner.l4_off + 16,
                         l4_checksum(pseudo, segment[:16] + b"\x00\x00" + segment[18:]))
    elif off.udp_cksum and inner.l4_proto == K.IPPROTO_UDP:
        _write_udp_checksum(out, inner)
    elif off.sctp_cksum and inner.l4_proto == K.IPPROTO_SCTP:
        struct.pack_into("<I", out, inner.l4_off + 8, sctp_checksum(segment))
    return bytes(out)


def _write_udp_checksum(out: bytearray, stack: Stack) -> None:
    l3 = stack.l3
    segment = bytes(out[stack.l4_off:])
    pseudo = pseudo_header(l3.src, l3.dst, K.IPPROTO_UDP, len(segment))
    value = l4_checksum(pseudo, segment[:6] + b"\x00\x00" + segment[8:])
    struct.pack_into(">H", out, stack.l4_off + 6, value or 0xFFFF)


def _segmented_frames(data: bytes, inner: Stack, off: _Offloads, segsz: int,
                      tag_off: int | None) -> list[WireFrame] | None:
    """Frames for TSO / UDP segmentation."""
    l3 = inner.l3
    if l3 is None or inner.l4_len == 0 or segsz <= 0:
        return None
    hdr_end = inner.payload_off
    headers = data[:hdr_end]
    payload = data[hdr_end:]
    n = max(1, (len(payload) + segsz - 1) // segsz)
    frames: list[WireFrame] = []
    for i in range(n):
        chunk = payload[i * segsz:(i + 1) * segsz]
        frame = bytearray(headers + chunk)
        dont_care: list[tuple[int, int]] = []
        want = inner.l4_len + len(chunk)
        if l3.kind == "ipv4":
            struct.pack_into(">H", frame, l3.off + 2, l3.length + want)
            struct.pack_into(">H", frame, l3.off + 4,
                             (_be16(headers, l3.off + 4) + i) & 0xFFFF)
            dont_care.append((l3.off + 4, 2))
            struct.pack_into(">H", frame, l3.off + 10,
                             ipv4_checksum(bytes(frame[l3.off:l3.off + l3.length])))
        else:
            struct.pack_into(">H", frame, l3.off + 4, l3.length - 40 + want)
        segment = bytes(frame[inner.l4_off:])
        pseudo = pseudo_header(l3.src, l3.dst, inner.l4_proto, len(segment))
        if inner.l4_proto == K.IPPROTO_TCP:
            base_seq = struct.unpack_from(">I", headers, inner.l4_off + 4)[0]
            struct.pack_into(">I", frame, inner.l4_off + 4,
                             (base_seq + i * segsz) & 0xFFFFFFFF)
            flags = headers[inner.l4_off + 13]
            last = i == n - 1
            new_flags = flags & ~(TCP_FIN | TCP_PSH)
            if last:
                new_flags |= TCP_PSH | (flags & TCP_FIN)
            frame[inner.l4_off + 13] = new_flags
            dont_care.append((inner.l4_off + 13, 1))
            # the sequence number and flags changed: checksum the new segment
            segment = bytes(frame[inner.l4_off:])
            struct.pack_into(">H", frame, inner.l4_off + 16,
                             l4_checksum(pseudo, segment[:16] + b"\x00\x00" + segment[18:]))
        elif inner.l4_proto == K.IPPROTO_UDP:
            struct.pack_into(">H", frame, inner.l4_off + 4, want)
            # With the checksum offload the PMD has put the pseudo-header sum
            # in the field, so every segment gets a real checksum. Without it
            # a zero field (IPv4 only) means "no checksum" and stays zero.
            if off.udp_cksum or l3.kind == "ipv6" or \
                    headers[inner.l4_off + 6:inner.l4_off + 8] != b"\x00\x00":
                _write_udp_checksum(frame, inner)
        else:
            return None
        # the tag lives in exactly one chunk (or in the headers, which every
        # frame repeats)
        ftag = None
        if tag_off is not None:
            if tag_off < hdr_end:
                ftag = tag_off
            else:
                rel = tag_off - hdr_end
                if rel // segsz == i:
                    ftag = hdr_end + rel - i * segsz
        frames.append(WireFrame(bytes(frame), ftag, tuple(dont_care)))
    return frames


def _insert_vlan(frame: WireFrame, tag_bytes: bytes) -> WireFrame:
    data = frame.data[:12] + tag_bytes + frame.data[12:]
    shift = len(tag_bytes)
    tag_off = None if frame.tag_off is None else frame.tag_off + shift
    dont_care = tuple((off + shift, length) for off, length in frame.dont_care)
    return WireFrame(data, tag_off, dont_care)


def _overrides_consistent(pkt: Pkt) -> bool:
    """Do the forced mbuf / segment values leave the bytes on the wire unchanged?"""
    meta = pkt.meta
    total = pkt.pkt_len
    if meta.pkt_len is not None and meta.pkt_len != total:
        return False
    if meta.nb_segs is not None and meta.nb_segs != pkt.n_segs:
        return False
    for seg in pkt.segs:
        if seg.data_len is not None and seg.data_len != len(seg.payload):
            return False
    if meta.data_len is not None and pkt.segs and meta.data_len != len(pkt.segs[0].payload):
        return False
    return True


def predict_wire_ex(pkt: Pkt, cfg: PortCfg, caps: PortCaps | None = None) -> WirePrediction | None:
    """Like :func:`predict_wire`, with the per-frame detail the differ needs."""
    try:
        return _predict(pkt, cfg, caps)
    except Exception:
        return None


def _predict(pkt: Pkt, cfg: PortCfg, caps: PortCaps | None) -> WirePrediction | None:
    abi = caps.abi if caps is not None else Abi()
    meta = pkt.meta
    flags = meta.ol_flags
    if not _overrides_consistent(pkt):
        return None
    data = pkt.data
    parsed = parse_packet(data)
    if parsed is None:
        return None
    inner, outer = parsed
    l3 = inner.l3
    if l3 is None or inner.l4_len == 0:
        return None
    if (meta.l2_len, meta.l3_len, meta.l4_len) != (inner.l2_len, l3.length, inner.l4_len):
        return None
    if outer is not None:
        if outer.l3 is None:
            return None
        if (meta.outer_l2_len, meta.outer_l3_len) != (outer.l2_len, outer.l3.length):
            return None
    elif meta.outer_l2_len or meta.outer_l3_len:
        return None
    truth = pkt.truth
    if truth is not None:
        if (truth.l2_len, truth.l3_len, truth.l4_len) != (inner.l2_len, l3.length, inner.l4_len):
            return None
        if truth.payload_off != inner.payload_off:
            return None
        if truth.eth_type and truth.eth_type != (K.ETH_P_IP if l3.kind == "ipv4" else K.ETH_P_IPV6):
            return None
        if truth.ip_proto and truth.ip_proto != inner.l4_proto:
            return None
    if flags & abi.mbuf_tx["TX_TUNNEL_MASK"]:
        return None                    # the device builds the outer headers
    off = _effective_offloads(flags, cfg, caps, abi)
    if off is None:
        return None
    t = abi.mbuf_tx
    if (flags & t["TX_IPV4"]) and l3.kind != "ipv4":
        return None
    if (flags & t["TX_IPV6"]) and l3.kind != "ipv6":
        return None
    if (off.tcp_cksum and inner.l4_proto != K.IPPROTO_TCP) or \
            (off.udp_cksum and inner.l4_proto != K.IPPROTO_UDP) or \
            (off.sctp_cksum and inner.l4_proto != K.IPPROTO_SCTP):
        return None
    if off.tso and inner.l4_proto != K.IPPROTO_TCP:
        return None
    if off.uso and inner.l4_proto != K.IPPROTO_UDP:
        return None
    if (off.tso or off.uso) and meta.tso_segsz == 0:
        return None
    if (off.tso and not off.tcp_cksum) or (off.uso and not off.udp_cksum):
        return None                    # segmentation without the checksum offload
    if not _lengths_consistent(data, inner, outer, off):
        return None

    if off.tso or off.uso:
        frames = _segmented_frames(data, inner, off, meta.tso_segsz, pkt.tag_off)
        if frames is None:
            return None
    else:
        frames = [WireFrame(_complete_checksums(data, inner, outer, off), pkt.tag_off)]

    inserted = 0
    if off.qinq:
        if not cfg.pvid:
            return None                # the outer tag's VID comes from the port
        tag = struct.pack(">HH", TPID_S, cfg.pvid & 0xFFFF) + \
            struct.pack(">HH", TPID_C, meta.vlan_tci)
        frames = [_insert_vlan(f, tag) for f in frames]
        inserted = len(tag)
    elif off.vlan:
        tag = struct.pack(">HH", TPID_C, meta.vlan_tci)
        frames = [_insert_vlan(f, tag) for f in frames]
        inserted = len(tag)
    # Frames shorter than MIN_FRAME are padded by the MAC; the differ allows
    # for that instead of predicting padding bytes.
    return WirePrediction(frames, inserted)


def predict_wire(pkt: Pkt, cfg: PortCfg, caps: PortCaps | None = None) -> list[bytes] | None:
    """Frames the PMD should put on the wire for ``pkt``; None if unpredictable."""
    prediction = predict_wire_ex(pkt, cfg, caps)
    return None if prediction is None else prediction.data


# ---- what a receiver should see -------------------------------------------

def strip_tags(data: bytes, count: int) -> bytes:
    """Remove up to ``count`` VLAN tags that follow the source address."""
    off = 12
    while count > 0 and len(data) >= off + 4 and _be16(data, off) in VLAN_TPIDS:
        data = data[:off] + data[off + 4:]
        count -= 1
    return data


def count_tags(data: bytes) -> int:
    off, n = 12, 0
    while len(data) >= off + 4 and _be16(data, off) in VLAN_TPIDS:
        off += 4
        n += 1
    return n


def rx_strip_count(cfg: PortCfg, abi: Abi) -> int:
    """How many VLAN tags a port with this configuration strips on receive."""
    rx = abi.rx_offload
    if cfg.rx_offloads & rx.get("QINQ_STRIP", 0):
        return 2
    if cfg.rx_offloads & rx.get("VLAN_STRIP", 0):
        return 1
    return 0
