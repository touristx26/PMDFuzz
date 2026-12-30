"""Pure-Python packet building blocks and checksums.

Every builder returns bytes and is independent of the rest of the package, so
the same functions serve the seed generator, the tests and any tool that
needs a packet. Addresses and MACs may be given as text (``"192.0.2.1"``,
``"2001:db8::1"``, ``"02:00:00:00:00:01"``) or as raw bytes of the right
length.

Checksums written by the builders are correct. A checksum offload needs the
opposite: the application leaves the field at the value the PMD expects
(zero for the IPv4 header checksum and the SCTP CRC, the pseudo-header
checksum for TCP and UDP). :func:`prepare_offload` does that for a frame
described by a :class:`FrameInfo`.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, replace

from ..abi.dpdk_24_11 import (ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, ETH_P_MPLS_UC,
                              ETH_P_PPPOE_SES, ETH_P_QINQ, ETH_P_VLAN,
                              IPPROTO_GRE, IPPROTO_ICMP, IPPROTO_ICMPV6,
                              IPPROTO_IPIP, IPPROTO_SCTP, IPPROTO_TCP,
                              IPPROTO_UDP)

# TCP flag bits
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80

# IPv6 extension header types
IPV6_HOP_BY_HOP = 0
IPV6_ROUTING = 43
IPV6_FRAGMENT = 44
IPV6_AH = 51
IPV6_DEST_OPTS = 60

VXLAN_UDP_PORT = 4789
GENEVE_UDP_PORT = 6081
GTPU_UDP_PORT = 2152

PPP_IPV4 = 0x0021
PPP_IPV6 = 0x0057

IPV6_IN_IP = 41

DEFAULT_SRC_MAC = "02:00:00:00:00:01"
DEFAULT_DST_MAC = "02:00:00:00:00:02"
DEFAULT_SRC_IP4 = "192.0.2.1"
DEFAULT_DST_IP4 = "192.0.2.2"
DEFAULT_SRC_IP6 = "2001:db8::1"
DEFAULT_DST_IP6 = "2001:db8::2"


# ---- address helpers ---------------------------------------------------------

def mac_bytes(value) -> bytes:
    """Six bytes from text (``aa:bb:...`` or ``aa-bb-...``) or raw bytes."""
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) != 6:
            raise ValueError(f"MAC address must be 6 bytes, got {len(raw)}")
        return raw
    parts = str(value).replace("-", ":").strip().split(":")
    if len(parts) != 6:
        raise ValueError(f"bad MAC address {value!r}")
    return bytes(int(p, 16) for p in parts)


def ip4_bytes(value) -> bytes:
    if isinstance(value, (bytes, bytearray)) and len(value) == 4:
        return bytes(value)
    return ipaddress.IPv4Address(value).packed


def ip6_bytes(value) -> bytes:
    if isinstance(value, (bytes, bytearray)) and len(value) == 16:
        return bytes(value)
    return ipaddress.IPv6Address(value).packed


def addr_bytes(value) -> bytes:
    """Four or sixteen raw address bytes, whichever the value denotes."""
    if isinstance(value, (bytes, bytearray)):
        if len(value) in (4, 16):
            return bytes(value)
        raise ValueError(f"address must be 4 or 16 bytes, got {len(value)}")
    return ipaddress.ip_address(value).packed


# ---- link layer ---------------------------------------------------------------

def ether(dst=DEFAULT_DST_MAC, src=DEFAULT_SRC_MAC, ethertype=ETH_P_IP) -> bytes:
    """Ethernet II header, 14 bytes."""
    return mac_bytes(dst) + mac_bytes(src) + struct.pack("!H", ethertype & 0xFFFF)


def vlan(tci: int, tpid: int = ETH_P_VLAN) -> bytes:
    """One VLAN tag, 4 bytes. ``tci`` carries PCP, DEI and the 12-bit VID."""
    return struct.pack("!HH", tpid & 0xFFFF, tci & 0xFFFF)


def mpls(label: int, tc: int = 0, s: int = 1, ttl: int = 64) -> bytes:
    """One MPLS label stack entry, 4 bytes (label, TC, bottom-of-stack, TTL)."""
    entry = ((label & 0xFFFFF) << 12) | ((tc & 0x7) << 9) | ((s & 1) << 8) | (ttl & 0xFF)
    return struct.pack("!I", entry)


def pppoe(session_id: int, protocol: int, payload_len: int, code: int = 0x00,
          ver_type: int = 0x11) -> bytes:
    """PPPoE session header (6 bytes) plus the PPP protocol field (2 bytes).

    ``payload_len`` is the length of the PPP payload that follows, without the
    protocol field; the header's length includes it.
    """
    return struct.pack("!BBHHH", ver_type & 0xFF, code & 0xFF, session_id & 0xFFFF,
                       (payload_len + 2) & 0xFFFF, protocol & 0xFFFF)


# ---- network layer -------------------------------------------------------------

def ipv4_flags_frag(df: bool = False, mf: bool = False, offset: int = 0) -> int:
    """The 16-bit flags / fragment-offset field of an IPv4 header."""
    return ((0x2 if df else 0) | (0x1 if mf else 0)) << 13 | (offset & 0x1FFF)


def ipv4(src=DEFAULT_SRC_IP4, dst=DEFAULT_DST_IP4, proto=IPPROTO_TCP,
         payload_len: int = 0, ttl: int = 64, tos: int = 0, ident: int = 0,
         flags_frag: int = 0, options: bytes = b"") -> bytes:
    """IPv4 header with a correct header checksum.

    ``options`` is zero padded to a 4-byte boundary; the header is at most
    60 bytes.
    """
    if len(options) % 4:
        options = options + b"\x00" * (4 - len(options) % 4)
    ihl = 5 + len(options) // 4
    if ihl > 15:
        raise ValueError("IPv4 options longer than 40 bytes")
    total = 20 + len(options) + payload_len
    if total > 0xFFFF:
        raise ValueError(f"IPv4 total length {total} does not fit in 16 bits")
    hdr = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, tos & 0xFF, total,
                      ident & 0xFFFF, flags_frag & 0xFFFF, ttl & 0xFF,
                      proto & 0xFF, 0, ip4_bytes(src), ip4_bytes(dst)) + options
    csum = ipv4_checksum(hdr)
    return hdr[:10] + struct.pack("!H", csum) + hdr[12:]


def ipv6(src=DEFAULT_SRC_IP6, dst=DEFAULT_DST_IP6, nxt=IPPROTO_TCP,
         payload_len: int = 0, hop: int = 64, tc: int = 0, flow: int = 0) -> bytes:
    """IPv6 header, 40 bytes. ``nxt`` is the next header (an extension header
    type when one follows)."""
    vtcfl = (6 << 28) | ((tc & 0xFF) << 20) | (flow & 0xFFFFF)
    return struct.pack("!IHBB16s16s", vtcfl, payload_len & 0xFFFF, nxt & 0xFF,
                       hop & 0xFF, ip6_bytes(src), ip6_bytes(dst))


def ipv6_ext(nxt: int, kind: int, body: bytes = b"") -> bytes:
    """An IPv6 Hop-by-Hop, Routing, Destination-Options or AH header.

    ``kind`` is this header's own type (the value the preceding header's
    next-header field must carry); it is not part of the returned bytes.
    ``nxt`` is the header that follows this one. The result is a multiple of
    8 bytes, at least 8, as the length field requires.
    """
    if kind not in (IPV6_HOP_BY_HOP, IPV6_ROUTING, IPV6_DEST_OPTS, IPV6_AH):
        raise ValueError(f"not an extension header type: {kind}")
    if kind == IPV6_AH:
        # AH length is in 4-octet units, minus 2
        pad = (-(len(body) + 2)) % 4
        total = 2 + len(body) + pad
        if total < 12:
            pad += 12 - total
            total = 12
        return struct.pack("!BB", nxt & 0xFF, total // 4 - 2) + body + b"\x00" * pad
    pad = (-(len(body) + 2)) % 8
    total = 2 + len(body) + pad
    if total < 8:
        pad += 8 - total
        total += 8 - total
    return struct.pack("!BB", nxt & 0xFF, total // 8 - 1) + body + b"\x00" * pad


def ipv6_frag(nxt: int, offset: int = 0, more: bool = False, ident: int = 0) -> bytes:
    """IPv6 fragment header, 8 bytes."""
    return struct.pack("!BBHI", nxt & 0xFF, 0, ((offset & 0xFFF8) | (1 if more else 0)),
                       ident & 0xFFFFFFFF)


def arp(oper: int = 1, sha=DEFAULT_SRC_MAC, spa=DEFAULT_SRC_IP4,
        tha="00:00:00:00:00:00", tpa=DEFAULT_DST_IP4, htype: int = 1,
        ptype: int = ETH_P_IP) -> bytes:
    """ARP message for IPv4 over Ethernet, 28 bytes."""
    return (struct.pack("!HHBBH", htype & 0xFFFF, ptype & 0xFFFF, 6, 4, oper & 0xFFFF)
            + mac_bytes(sha) + ip4_bytes(spa) + mac_bytes(tha) + ip4_bytes(tpa))


# ---- transport layer -----------------------------------------------------------

def tcp(sport: int, dport: int, seq: int = 0, ack: int = 0, flags: int = TCP_SYN,
        window: int = 65535, options: bytes = b"", urgent: int = 0) -> bytes:
    """TCP header with a zero checksum field; options are padded to 4 bytes."""
    if len(options) % 4:
        options = options + b"\x00" * (4 - len(options) % 4)
    doff = 5 + len(options) // 4
    if doff > 15:
        raise ValueError("TCP options longer than 40 bytes")
    return struct.pack("!HHIIBBHHH", sport & 0xFFFF, dport & 0xFFFF,
                       seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, doff << 4, flags & 0xFF,
                       window & 0xFFFF, 0, urgent & 0xFFFF) + options


def udp(sport: int, dport: int, payload_len: int) -> bytes:
    """UDP header with a zero checksum field; length covers the payload."""
    return struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF,
                       (8 + payload_len) & 0xFFFF, 0)


def sctp_data(tsn: int, stream: int, ssn: int, ppid: int, data: bytes,
              flags: int = 0x03) -> bytes:
    """One SCTP DATA chunk, padded to a 4-byte boundary."""
    chunk = struct.pack("!BBHIHHI", 0, flags & 0xFF, 16 + len(data), tsn & 0xFFFFFFFF,
                        stream & 0xFFFF, ssn & 0xFFFF, ppid & 0xFFFFFFFF) + data
    if len(chunk) % 4:
        chunk += b"\x00" * (4 - len(chunk) % 4)
    return chunk


def sctp(sport: int, dport: int, vtag: int = 0, chunks: bytes = b"",
         tsn: int = 0) -> bytes:
    """SCTP common header plus chunks, with a correct CRC-32c.

    When ``chunks`` is empty a single empty DATA chunk is used.
    """
    if not chunks:
        chunks = sctp_data(tsn, 0, 0, 0, b"")
    pkt = struct.pack("!HHII", sport & 0xFFFF, dport & 0xFFFF, vtag & 0xFFFFFFFF, 0)
    pkt += chunks
    return pkt[:8] + struct.pack("<I", sctp_crc32c(pkt)) + pkt[12:]


def icmp(typ: int = 8, code: int = 0, ident: int = 0, seq: int = 0,
         payload: bytes = b"") -> bytes:
    """ICMP message with a correct checksum (no pseudo header)."""
    msg = struct.pack("!BBHHH", typ & 0xFF, code & 0xFF, 0, ident & 0xFFFF,
                      seq & 0xFFFF) + payload
    csum = ipv4_checksum(msg)
    return msg[:2] + struct.pack("!H", csum) + msg[4:]


def icmpv6(src=DEFAULT_SRC_IP6, dst=DEFAULT_DST_IP6, typ: int = 128, code: int = 0,
           ident: int = 0, seq: int = 0, payload: bytes = b"") -> bytes:
    """ICMPv6 message with a correct checksum (pseudo header with next header 58)."""
    msg = struct.pack("!BBHHH", typ & 0xFF, code & 0xFF, 0, ident & 0xFFFF,
                      seq & 0xFFFF) + payload
    partial = pseudo_header_checksum(src, dst, IPPROTO_ICMPV6, len(msg))
    csum = (~ones_complement_sum(msg, partial)) & 0xFFFF
    return msg[:2] + struct.pack("!H", csum) + msg[4:]


# ---- tunnels ---------------------------------------------------------------------

def vxlan(vni: int, src_port: int = VXLAN_UDP_PORT, flags: int = 0x08) -> bytes:
    """VXLAN header, 8 bytes.

    ``src_port`` is not part of the header (it belongs to the outer UDP
    header, which the caller builds); it is accepted so that a template can
    pass the port it used and is otherwise ignored.
    """
    return struct.pack("!B3s3sB", flags & 0xFF, b"\x00\x00\x00",
                       (vni & 0xFFFFFF).to_bytes(3, "big"), 0)


def geneve_option(opt_class: int, opt_type: int, data: bytes) -> bytes:
    """One GENEVE TLV option, padded to a 4-byte boundary."""
    if len(data) % 4:
        data = data + b"\x00" * (4 - len(data) % 4)
    return struct.pack("!HBB", ((opt_class & 0x1F) << 5) | (opt_type & 0x1F),
                       len(data) // 4, 0) + data


def geneve(vni: int, proto: int, options: bytes = b"") -> bytes:
    """GENEVE header (8 bytes) plus options. ``proto`` is the EtherType of
    the encapsulated frame."""
    if len(options) % 4:
        options = options + b"\x00" * (4 - len(options) % 4)
    return struct.pack("!BBH3sB", len(options) // 4 & 0x3F, 0, proto & 0xFFFF,
                       (vni & 0xFFFFFF).to_bytes(3, "big"), 0) + options


def gre(protocol: int, key: int | None = None, seq: int | None = None,
        checksum: bool = False) -> bytes:
    """GRE header. The checksum, when requested, covers the header only;
    use :func:`gre_checksum` for the header plus payload."""
    flags = 0
    if checksum:
        flags |= 0x8000
    if key is not None:
        flags |= 0x2000
    if seq is not None:
        flags |= 0x1000
    out = struct.pack("!HH", flags, protocol & 0xFFFF)
    if checksum:
        out += b"\x00\x00\x00\x00"
    if key is not None:
        out += struct.pack("!I", key & 0xFFFFFFFF)
    if seq is not None:
        out += struct.pack("!I", seq & 0xFFFFFFFF)
    if checksum:
        csum = gre_checksum(out)
        out = out[:4] + struct.pack("!H", csum) + out[6:]
    return out


def gre_checksum(data: bytes) -> int:
    """The IP-style checksum of a GRE header and its payload, with the
    checksum field itself taken as zero."""
    if len(data) >= 6:
        data = data[:4] + b"\x00\x00" + data[6:]
    return ipv4_checksum(data)


def gtp_u(teid: int, payload_len: int, flags: int = 0x30, msg_type: int = 0xFF,
          seq: int | None = None, npdu: int | None = None,
          next_ext: int | None = None) -> bytes:
    """GTPv1-U header. ``payload_len`` is the length of what follows the
    8 mandatory bytes; the optional 4 bytes are added when E, S or PN is set
    in ``flags`` or any of ``seq`` / ``npdu`` / ``next_ext`` is given."""
    optional = bool(flags & 0x07) or any(v is not None for v in (seq, npdu, next_ext))
    length = payload_len + (4 if optional else 0)
    out = struct.pack("!BBHI", flags & 0xFF, msg_type & 0xFF, length & 0xFFFF,
                      teid & 0xFFFFFFFF)
    if optional:
        out += struct.pack("!HBB", (seq or 0) & 0xFFFF, (npdu or 0) & 0xFF,
                           (next_ext or 0) & 0xFF)
    return out


# ---- checksums ---------------------------------------------------------------------

def ones_complement_sum(data: bytes, init: int = 0) -> int:
    """16-bit one's complement sum of ``data`` (odd lengths are zero padded)."""
    if len(data) & 1:
        data = data + b"\x00"
    total = init + sum(struct.unpack(f"!{len(data) // 2}H", data)) if data else init
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total & 0xFFFF


def ipv4_checksum(hdr: bytes) -> int:
    """The IPv4 / ICMP / GRE checksum of ``hdr``."""
    return (~ones_complement_sum(hdr)) & 0xFFFF


def pseudo_header_checksum(src, dst, proto: int, length: int) -> int:
    """The partial (not complemented) sum of a TCP / UDP / ICMPv6 pseudo
    header. This is the value an application leaves in the L4 checksum field
    when the PMD completes the checksum."""
    src_b, dst_b = addr_bytes(src), addr_bytes(dst)
    if len(src_b) != len(dst_b):
        raise ValueError("source and destination must be the same address family")
    return ones_complement_sum(src_b + dst_b + struct.pack("!BBH", 0, proto & 0xFF,
                                                           length & 0xFFFF))


def tcp_checksum(src, dst, tcp_bytes: bytes) -> int:
    """The TCP checksum of a segment whose checksum field is ignored."""
    seg = bytearray(tcp_bytes)
    if len(seg) < 20:
        raise ValueError("TCP segment shorter than its header")
    seg[16:18] = b"\x00\x00"
    partial = pseudo_header_checksum(src, dst, IPPROTO_TCP, len(seg))
    return (~ones_complement_sum(bytes(seg), partial)) & 0xFFFF


def udp_checksum(src, dst, udp_bytes: bytes) -> int:
    """The UDP checksum of a datagram whose checksum field is ignored.
    Zero is returned as 0xFFFF, as RFC 768 requires."""
    dgram = bytearray(udp_bytes)
    if len(dgram) < 8:
        raise ValueError("UDP datagram shorter than its header")
    dgram[6:8] = b"\x00\x00"
    partial = pseudo_header_checksum(src, dst, IPPROTO_UDP, len(dgram))
    csum = (~ones_complement_sum(bytes(dgram), partial)) & 0xFFFF
    return csum if csum else 0xFFFF


_CRC32C_TABLE: tuple = ()


def _crc32c_table() -> tuple:
    global _CRC32C_TABLE
    if not _CRC32C_TABLE:
        table = []
        for i in range(256):
            crc = i
            for _ in range(8):
                crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
            table.append(crc)
        _CRC32C_TABLE = tuple(table)
    return _CRC32C_TABLE


def sctp_crc32c(data: bytes) -> int:
    """CRC-32c (Castagnoli) as used by SCTP. The packet stores it little
    endian; ``sctp()`` does that for you."""
    table = _crc32c_table()
    crc = 0xFFFFFFFF
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


# ---- parsing -----------------------------------------------------------------------

@dataclass(frozen=True)
class FrameInfo:
    """Where the headers of a frame are, as far as the parser could tell.

    ``l2_len`` / ``l3_len`` / ``l4_len`` are the lengths of the outermost
    headers, which is what an mbuf without offload flags declares. For a
    tunnel, ``inner`` describes the encapsulated packet.
    """

    l2_len: int = 0
    eth_type: int = 0
    vlan_tags: int = 0
    l3_off: int = 0
    l3_len: int = 0
    l4_off: int = 0
    l4_len: int = 0
    l4_proto: int = 0
    payload_off: int = 0
    tunnel: str = ""
    inner: "FrameInfo | None" = None
    truncated: bool = False

    @property
    def header_len(self) -> int:
        return self.l2_len + self.l3_len + self.l4_len

    def innermost(self) -> "FrameInfo":
        info = self
        while info.inner is not None:
            info = info.inner
        return info


def _parse_ip(frame: bytes, off: int, eth_type: int, depth: int) -> FrameInfo:
    """Parse from the L3 header at ``off``; ``l2_len`` is set by the caller."""
    n = len(frame)
    base = FrameInfo(l2_len=off, eth_type=eth_type, l3_off=off)
    if eth_type == ETH_P_IP:
        if off + 20 > n:
            return replace(base, truncated=True)
        ihl = (frame[off] & 0x0F) * 4
        proto = frame[off + 9]
        l3_len = ihl
    elif eth_type == ETH_P_IPV6:
        if off + 40 > n:
            return replace(base, truncated=True)
        proto = frame[off + 6]
        pos = off + 40
        for _ in range(8):
            if proto in (IPV6_HOP_BY_HOP, IPV6_ROUTING, IPV6_DEST_OPTS):
                if pos + 2 > n:
                    return replace(base, truncated=True)
                nxt, hdrlen = frame[pos], (frame[pos + 1] + 1) * 8
            elif proto == IPV6_FRAGMENT:
                if pos + 8 > n:
                    return replace(base, truncated=True)
                nxt, hdrlen = frame[pos], 8
            elif proto == IPV6_AH:
                if pos + 2 > n:
                    return replace(base, truncated=True)
                nxt, hdrlen = frame[pos], (frame[pos + 1] + 2) * 4
            else:
                break
            proto = nxt
            pos += hdrlen
        l3_len = pos - off
    elif eth_type == ETH_P_ARP:
        l3_len = 28
        if off + l3_len > n:
            return replace(base, truncated=True)
        return replace(base, l3_len=l3_len, l4_off=off + l3_len,
                       payload_off=off + l3_len)
    else:
        return replace(base, payload_off=off)

    l4_off = off + l3_len
    l4_len = 0
    inner = None
    tunnel = ""
    if proto == IPPROTO_TCP:
        if l4_off + 20 > n:
            return replace(base, l3_len=l3_len, l4_off=l4_off, l4_proto=proto,
                           truncated=True)
        l4_len = (frame[l4_off + 12] >> 4) * 4
        if l4_len < 20:
            l4_len = 20
    elif proto == IPPROTO_UDP:
        if l4_off + 8 > n:
            return replace(base, l3_len=l3_len, l4_off=l4_off, l4_proto=proto,
                           truncated=True)
        l4_len = 8
        dport = struct.unpack_from("!H", frame, l4_off + 2)[0]
        if depth < 2:
            if dport == VXLAN_UDP_PORT:
                tunnel, extra = "vxlan", 8
            elif dport == GENEVE_UDP_PORT:
                if l4_off + 16 > n:
                    return replace(base, l3_len=l3_len, l4_off=l4_off,
                                   l4_proto=proto, l4_len=l4_len, truncated=True)
                tunnel, extra = "geneve", 8 + (frame[l4_off + 8] & 0x3F) * 4
            elif dport == GTPU_UDP_PORT:
                if l4_off + 16 > n:
                    return replace(base, l3_len=l3_len, l4_off=l4_off,
                                   l4_proto=proto, l4_len=l4_len, truncated=True)
                tunnel = "gtpu"
                extra = 8 + (4 if frame[l4_off + 8] & 0x07 else 0)
            else:
                extra = 0
            if tunnel:
                inner = _parse_inner(frame, l4_off + l4_len + extra, depth + 1)
    elif proto == IPPROTO_SCTP:
        l4_len = 12
    elif proto in (IPPROTO_ICMP, IPPROTO_ICMPV6):
        l4_len = 8
    elif proto == IPPROTO_GRE:
        if l4_off + 4 > n:
            return replace(base, l3_len=l3_len, l4_off=l4_off, l4_proto=proto,
                           truncated=True)
        flags = struct.unpack_from("!H", frame, l4_off)[0]
        l4_len = 4 + (4 if flags & 0x8000 else 0) + (4 if flags & 0x2000 else 0) \
            + (4 if flags & 0x1000 else 0)
        if depth < 2:
            tunnel = "gre"
            inner = _parse_inner(frame, l4_off + l4_len, depth + 1)
    elif proto in (IPPROTO_IPIP, IPV6_IN_IP):
        if depth < 2:
            tunnel = "ipip"
            inner_type = ETH_P_IP if proto == IPPROTO_IPIP else ETH_P_IPV6
            inner = _parse_ip(frame, l4_off, inner_type, depth + 1)
            inner = replace(inner, l2_len=0)
    payload_off = l4_off + l4_len
    if l4_len and payload_off > n:
        return replace(base, l3_len=l3_len, l4_off=l4_off, l4_len=l4_len,
                       l4_proto=proto, truncated=True)
    return FrameInfo(l2_len=off, eth_type=eth_type, l3_off=off, l3_len=l3_len,
                     l4_off=l4_off, l4_len=l4_len, l4_proto=proto,
                     payload_off=payload_off, tunnel=tunnel, inner=inner)


def _parse_inner(frame: bytes, off: int, depth: int) -> FrameInfo | None:
    """Parse an encapsulated packet that may or may not start with Ethernet.

    Offsets in the result are absolute, like everywhere else in this module.
    """
    if off >= len(frame):
        return None
    if frame[off] >> 4 in (4, 6) and not _looks_like_ether(frame, off):
        eth_type = ETH_P_IP if frame[off] >> 4 == 4 else ETH_P_IPV6
        info = _parse_ip(frame, off, eth_type, depth)
        return replace(info, l2_len=0)
    return _parse_ether(frame, off, depth)


def _looks_like_ether(frame: bytes, off: int) -> bool:
    if off + 14 > len(frame):
        return False
    eth_type = struct.unpack_from("!H", frame, off + 12)[0]
    return eth_type in (ETH_P_IP, ETH_P_IPV6, ETH_P_VLAN, ETH_P_QINQ, ETH_P_ARP,
                        ETH_P_MPLS_UC, 0x8848, ETH_P_PPPOE_SES)


def parse_frame(frame: bytes, depth: int = 0) -> FrameInfo:
    """Locate the headers of an Ethernet frame. Never raises: a frame it
    cannot follow comes back with ``truncated`` set or with zero lengths."""
    return _parse_ether(frame, 0, depth)


def _parse_ether(frame: bytes, off: int, depth: int) -> FrameInfo:
    n = len(frame)
    if off + 14 > n:
        return FrameInfo(truncated=True)
    eth_type = struct.unpack_from("!H", frame, off + 12)[0]
    pos = off + 14
    vlan_tags = 0
    while eth_type in (ETH_P_VLAN, ETH_P_QINQ, 0x9100):
        if pos + 4 > n:
            return FrameInfo(l2_len=pos - off, eth_type=eth_type,
                             vlan_tags=vlan_tags, truncated=True)
        eth_type = struct.unpack_from("!H", frame, pos + 2)[0]
        pos += 4
        vlan_tags += 1
    if eth_type in (ETH_P_MPLS_UC, 0x8848):
        while True:
            if pos + 4 > n:
                return FrameInfo(l2_len=pos - off, eth_type=eth_type, truncated=True)
            bottom = struct.unpack_from("!I", frame, pos)[0] & 0x100
            pos += 4
            if bottom:
                break
        if pos >= n:
            return FrameInfo(l2_len=pos - off, eth_type=eth_type, truncated=True)
        version = frame[pos] >> 4
        eth_type = ETH_P_IP if version == 4 else ETH_P_IPV6 if version == 6 else 0
    elif eth_type == ETH_P_PPPOE_SES:
        if pos + 8 > n:
            return FrameInfo(l2_len=pos - off, eth_type=eth_type, truncated=True)
        ppp = struct.unpack_from("!H", frame, pos + 6)[0]
        pos += 8
        eth_type = ETH_P_IP if ppp == PPP_IPV4 else ETH_P_IPV6 if ppp == PPP_IPV6 else 0
    info = _parse_ip(frame, pos, eth_type, depth)
    return replace(info, l2_len=pos - off, vlan_tags=vlan_tags)


def _checksum_problems(frame: bytes, info: FrameInfo, label: str, out: list) -> None:
    if info.truncated:
        out.append(f"{label}truncated frame")
        return
    if info.eth_type == ETH_P_IP and info.l3_len >= 20:
        hdr = frame[info.l3_off:info.l3_off + info.l3_len]
        if ones_complement_sum(hdr) != 0xFFFF:
            out.append(f"{label}bad IPv4 header checksum")
    if info.l4_len and info.l4_off + info.l4_len <= len(frame):
        src = frame[info.l3_off + 12:info.l3_off + 16] if info.eth_type == ETH_P_IP else None
        dst = frame[info.l3_off + 16:info.l3_off + 20] if info.eth_type == ETH_P_IP else None
        if info.eth_type == ETH_P_IPV6:
            src = frame[info.l3_off + 8:info.l3_off + 24]
            dst = frame[info.l3_off + 24:info.l3_off + 40]
        l4 = frame[info.l4_off:]
        if info.l4_proto == IPPROTO_TCP and len(l4) >= 20 and src is not None:
            stored = struct.unpack_from("!H", l4, 16)[0]
            if tcp_checksum(src, dst, l4) != stored:
                out.append(f"{label}bad TCP checksum")
        elif info.l4_proto == IPPROTO_UDP and len(l4) >= 8 and src is not None:
            stored = struct.unpack_from("!H", l4, 6)[0]
            if stored != 0 or info.eth_type == ETH_P_IPV6:
                if udp_checksum(src, dst, l4) != stored:
                    out.append(f"{label}bad UDP checksum")
        elif info.l4_proto == IPPROTO_SCTP and len(l4) >= 12:
            body = l4[:8] + b"\x00\x00\x00\x00" + l4[12:]
            if sctp_crc32c(body) != struct.unpack_from("<I", l4, 8)[0]:
                out.append(f"{label}bad SCTP CRC")
        elif info.l4_proto == IPPROTO_ICMP and len(l4) >= 8:
            # the stored checksum is part of the sum; a correct message
            # sums to 0xFFFF
            if ones_complement_sum(l4) != 0xFFFF:
                out.append(f"{label}bad ICMP checksum")
        elif info.l4_proto == IPPROTO_ICMPV6 and len(l4) >= 8 and src is not None:
            partial = pseudo_header_checksum(src, dst, IPPROTO_ICMPV6, len(l4))
            if ones_complement_sum(l4, partial) != 0xFFFF:
                out.append(f"{label}bad ICMPv6 checksum")
    if info.inner is not None:
        _checksum_problems(frame, info.inner, label + info.tunnel + ": ", out)


def verify_frame(frame: bytes) -> list[str]:
    """Check every checksum in a frame, tunnels included.

    Returns a list of problems; an empty list means the frame is consistent.
    A UDP checksum of zero over IPv4 means "not computed" and is accepted.
    """
    problems: list = []
    _checksum_problems(frame, parse_frame(frame), "", problems)
    return problems


# ---- offload preparation -----------------------------------------------------------

def zero_at(data: bytes, offset: int, width: int = 2) -> bytes:
    """A copy of ``data`` with ``width`` bytes at ``offset`` set to zero."""
    if offset < 0 or offset + width > len(data):
        raise ValueError("checksum field outside the buffer")
    return data[:offset] + b"\x00" * width + data[offset + width:]


def set_u16(data: bytes, offset: int, value: int) -> bytes:
    """A copy of ``data`` with the big-endian 16-bit field at ``offset`` set."""
    if offset < 0 or offset + 2 > len(data):
        raise ValueError("field outside the buffer")
    return data[:offset] + struct.pack("!H", value & 0xFFFF) + data[offset + 2:]


def prepare_offload(frame: bytes, info: FrameInfo, *, ip_checksum: bool = False,
                    l4_checksum: bool = False, outer_ip_checksum: bool = False,
                    outer_udp_checksum: bool = False) -> bytes:
    """Leave the checksum fields of ``frame`` the way a PMD expects them.

    ``info`` must describe ``frame`` (see :func:`parse_frame`).

    - IPv4 header checksum offload: the field is zeroed.
    - TCP / UDP checksum offload: the field is set to the pseudo-header
      checksum, which the PMD completes.
    - SCTP checksum offload: the CRC is zeroed.
    - Outer checksums (tunnel): the same on the outer IPv4 header and the
      outer UDP header.
    """
    out = frame
    if outer_ip_checksum or outer_udp_checksum:
        if info.eth_type != ETH_P_IP:
            raise ValueError("outer checksum offload needs an outer IPv4 header")
        if outer_ip_checksum:
            out = zero_at(out, info.l3_off + 10)
        if outer_udp_checksum and info.l4_proto == IPPROTO_UDP:
            out = zero_at(out, info.l4_off + 6)
    target = info.innermost() if info.inner is not None else info
    if ip_checksum and target.eth_type == ETH_P_IP:
        out = zero_at(out, target.l3_off + 10)
    if l4_checksum:
        if target.l4_proto == IPPROTO_TCP:
            src, dst = _l3_addrs(out, target)
            out = set_u16(out, target.l4_off + 16,
                          pseudo_header_checksum(src, dst, IPPROTO_TCP,
                                                 len(out) - target.l4_off))
        elif target.l4_proto == IPPROTO_UDP:
            src, dst = _l3_addrs(out, target)
            out = set_u16(out, target.l4_off + 6,
                          pseudo_header_checksum(src, dst, IPPROTO_UDP,
                                                 len(out) - target.l4_off))
        elif target.l4_proto == IPPROTO_SCTP:
            out = zero_at(out, target.l4_off + 8, 4)
    return out


def _l3_addrs(frame: bytes, info: FrameInfo):
    if info.eth_type == ETH_P_IP:
        return (frame[info.l3_off + 12:info.l3_off + 16],
                frame[info.l3_off + 16:info.l3_off + 20])
    return (frame[info.l3_off + 8:info.l3_off + 24],
            frame[info.l3_off + 24:info.l3_off + 40])
