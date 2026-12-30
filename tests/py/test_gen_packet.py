"""Tests for the packet building blocks and checksums.

The reference checksums are computed by a second, deliberately naive
implementation in this file, and by Scapy when it is installed.
"""

from __future__ import annotations

import struct

import pytest

from pmdfuzz.abi.dpdk_24_11 import (ETH_P_IP, ETH_P_IPV6, IPPROTO_GRE,
                                    IPPROTO_ICMP, IPPROTO_SCTP, IPPROTO_TCP,
                                    IPPROTO_UDP)
from pmdfuzz.gen import packet as pk

try:
    from scapy.all import Ether as _ScapyEther
except ImportError:      # pragma: no cover - depends on the environment
    _ScapyEther = None


# ---- independent reference ---------------------------------------------------

def ref_sum(data: bytes, init: int = 0) -> int:
    total = init
    for i in range(0, len(data) - 1, 2):
        total += (data[i] << 8) | data[i + 1]
    if len(data) & 1:
        total += data[-1] << 8
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def ref_l4_checksum(src: str, dst: str, proto: int, seg: bytes, field: int) -> int:
    import ipaddress
    s, d = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
    body = bytearray(seg)
    body[field:field + 2] = b"\x00\x00"
    total = ref_sum(s + d + struct.pack("!BBH", 0, proto, len(seg)))
    return (~ref_sum(bytes(body), total)) & 0xFFFF


# ---- checksums -----------------------------------------------------------------

def test_crc32c_check_value():
    # the standard CRC-32c check value
    assert pk.sctp_crc32c(b"123456789") == 0xE3069283


def test_ipv4_checksum_rfc1071():
    hdr = bytes.fromhex("45000073000040004011" + "0000" + "c0a80001c0a800c7")
    assert pk.ipv4_checksum(hdr) == 0xB861
    # a correct header sums to 0xFFFF with its checksum in place
    full = hdr[:10] + struct.pack("!H", 0xB861) + hdr[12:]
    assert pk.ones_complement_sum(full) == 0xFFFF


def test_ipv4_builder_checksum_matches_reference():
    hdr = pk.ipv4("10.0.0.1", "10.0.0.2", IPPROTO_UDP, 100, ttl=3, tos=0x20,
                  ident=0x1234, options=b"\x01\x01\x01\x00")
    assert len(hdr) == 24
    assert ref_sum(hdr) == 0xFFFF


def test_tcp_and_udp_checksums_match_reference():
    seg = pk.tcp(1234, 80, seq=0x11223344, ack=0x55667788, flags=pk.TCP_SYN,
                 options=b"\x02\x04\x05\xb4\x01\x01\x04\x02")
    seg = seg + b"payload!"
    assert pk.tcp_checksum("192.0.2.1", "192.0.2.2", seg) == \
        ref_l4_checksum("192.0.2.1", "192.0.2.2", IPPROTO_TCP, seg, 16)
    dgram = pk.udp(4321, 53, 9) + b"123456789"
    assert pk.udp_checksum("2001:db8::1", "2001:db8::2", dgram) == \
        ref_l4_checksum("2001:db8::1", "2001:db8::2", IPPROTO_UDP, dgram, 6)


def test_udp_checksum_zero_is_sent_as_ffff():
    # find a datagram whose checksum computes to zero
    for sport in range(1, 65536):
        dgram = pk.udp(sport, 1234, 4) + b"abcd"
        csum = (~pk.ones_complement_sum(
            dgram, pk.pseudo_header_checksum("192.0.2.1", "192.0.2.2", IPPROTO_UDP,
                                             len(dgram)))) & 0xFFFF
        if csum == 0:
            assert pk.udp_checksum("192.0.2.1", "192.0.2.2", dgram) == 0xFFFF
            return
    pytest.fail("no zero UDP checksum found")


def test_pseudo_header_checksum_is_partial():
    partial = pk.pseudo_header_checksum("192.0.2.1", "192.0.2.2", IPPROTO_TCP, 40)
    assert 0 <= partial <= 0xFFFF
    # completing it over a zeroed segment gives the same value as the full sum
    seg = pk.tcp(1, 2) + b"x" * 20
    assert pk.tcp_checksum("192.0.2.1", "192.0.2.2", seg) == \
        (~pk.ones_complement_sum(seg, partial)) & 0xFFFF


def test_sctp_packet_has_valid_crc():
    pkt = pk.sctp(5000, 5001, vtag=0x1234,
                  chunks=pk.sctp_data(1, 0, 0, 0, b"hello world!"))
    stored = struct.unpack_from("<I", pkt, 8)[0]
    body = pkt[:8] + b"\x00\x00\x00\x00" + pkt[12:]
    assert pk.sctp_crc32c(body) == stored


# ---- header sizes and fields ------------------------------------------------------

def test_header_sizes():
    assert len(pk.ether()) == 14
    assert len(pk.vlan(100)) == 4
    assert len(pk.vlan(100, 0x88A8)) == 4
    assert len(pk.ipv4("1.2.3.4", "5.6.7.8", 6, 0)) == 20
    assert len(pk.ipv4("1.2.3.4", "5.6.7.8", 6, 0, options=b"\x01" * 8)) == 28
    assert len(pk.ipv6()) == 40
    assert len(pk.ipv6_ext(IPPROTO_TCP, pk.IPV6_DEST_OPTS)) == 8
    assert len(pk.ipv6_ext(IPPROTO_TCP, pk.IPV6_HOP_BY_HOP, b"\x01" * 12)) == 16
    assert len(pk.ipv6_frag(IPPROTO_TCP, 0, True, 1)) == 8
    assert len(pk.tcp(1, 2)) == 20
    assert len(pk.tcp(1, 2, options=b"\x01" * 5)) == 28
    assert len(pk.udp(1, 2, 10)) == 8
    assert len(pk.sctp(1, 2)) >= 12
    assert len(pk.icmp()) == 8
    assert len(pk.icmpv6()) == 8
    assert len(pk.arp()) == 28
    assert len(pk.vxlan(1)) == 8
    assert len(pk.geneve(1, 0x6558)) == 8
    assert len(pk.geneve(1, 0x6558, pk.geneve_option(1, 1, b"\x00" * 4))) == 16
    assert len(pk.gre(0x0800)) == 4
    assert len(pk.gre(0x0800, key=1, seq=2)) == 12
    assert len(pk.gtp_u(1, 100)) == 8
    assert len(pk.gtp_u(1, 100, seq=1)) == 12
    assert len(pk.mpls(100)) == 4
    assert len(pk.pppoe(1, pk.PPP_IPV4, 100)) == 8


def test_header_fields():
    hdr = pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_UDP, 20, ttl=5, ident=0xABCD)
    assert hdr[0] == 0x45
    assert struct.unpack_from("!H", hdr, 2)[0] == 40
    assert hdr[8] == 5 and hdr[9] == IPPROTO_UDP
    assert hdr[12:16] == bytes([192, 0, 2, 1])
    seg = pk.tcp(1234, 80, flags=pk.TCP_SYN | pk.TCP_ACK)
    assert struct.unpack_from("!HH", seg, 0) == (1234, 80)
    assert seg[12] == 0x50 and seg[13] == 0x12
    assert pk.udp(1, 2, 10)[4:6] == b"\x00\x12"
    v6 = pk.ipv6("2001:db8::1", "2001:db8::2", IPPROTO_TCP, 20)
    assert v6[0] >> 4 == 6 and v6[6] == IPPROTO_TCP
    assert struct.unpack_from("!H", v6, 4)[0] == 20
    assert pk.vlan(0x2064) == bytes.fromhex("81002064")
    assert pk.mpls(100, tc=3, s=1, ttl=64) == struct.pack("!I", (100 << 12) | (3 << 9) | 0x100 | 64)


def test_bad_addresses_raise():
    with pytest.raises(ValueError):
        pk.mac_bytes("00:11:22")
    with pytest.raises(ValueError):
        pk.ip4_bytes("2001:db8::1")
    with pytest.raises(ValueError):
        pk.ipv4("1.2.3.4", "5.6.7.8", 6, 70000)
    with pytest.raises(ValueError):
        pk.ipv6_ext(IPPROTO_TCP, 99)


# ---- parsing and verification --------------------------------------------------------

def _tcp_frame(payload: bytes = b"x" * 20) -> bytes:
    seg = pk.tcp(1000, 2000, flags=pk.TCP_ACK)
    seg = pk.set_u16(seg, 16, pk.tcp_checksum("192.0.2.1", "192.0.2.2", seg + payload))
    return pk.ether() + pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_TCP, len(seg) + len(payload)) \
        + seg + payload


def test_parse_plain_frame():
    info = pk.parse_frame(_tcp_frame())
    assert (info.l2_len, info.l3_len, info.l4_len) == (14, 20, 20)
    assert info.eth_type == ETH_P_IP and info.l4_proto == IPPROTO_TCP
    assert info.payload_off == 54 and not info.truncated and info.inner is None


def test_parse_vlan_qinq_mpls_pppoe():
    ip = pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_UDP, 8)
    l4 = pk.udp(1, 2, 0)
    eth = pk.ether()[:12]
    tagged = eth + pk.vlan(10) + struct.pack("!H", ETH_P_IP) + ip + l4
    info = pk.parse_frame(tagged)
    assert (info.l2_len, info.vlan_tags, info.eth_type) == (18, 1, ETH_P_IP)
    qinq = eth + pk.vlan(20, 0x88A8) + pk.vlan(10) + struct.pack("!H", ETH_P_IP) + ip + l4
    info = pk.parse_frame(qinq)
    assert (info.l2_len, info.vlan_tags) == (22, 2)
    mpls = pk.ether(ethertype=0x8847) + pk.mpls(1, s=0) + pk.mpls(2, s=1) + ip + l4
    info = pk.parse_frame(mpls)
    assert (info.l2_len, info.l3_off, info.eth_type) == (22, 22, ETH_P_IP)
    pppoe = pk.ether(ethertype=0x8864) + pk.pppoe(1, pk.PPP_IPV4, len(ip) + len(l4)) + ip + l4
    info = pk.parse_frame(pppoe)
    assert (info.l2_len, info.eth_type) == (22, ETH_P_IP)


def test_parse_ipv6_extension_headers():
    # destination options first, then hop-by-hop; each names the next header
    ext = pk.ipv6_ext(pk.IPV6_HOP_BY_HOP, pk.IPV6_DEST_OPTS) \
        + pk.ipv6_ext(IPPROTO_TCP, pk.IPV6_HOP_BY_HOP)
    seg = pk.tcp(1, 2)
    frame = pk.ether(ethertype=ETH_P_IPV6) + pk.ipv6(nxt=pk.IPV6_DEST_OPTS, payload_len=len(ext) + len(seg)) \
        + ext + seg
    info = pk.parse_frame(frame)
    assert info.eth_type == ETH_P_IPV6
    assert info.l3_len == 40 + 16
    assert info.l4_proto == IPPROTO_TCP and info.l4_off == 14 + 56


def test_parse_tunnels():
    inner = pk.ether() + pk.ipv4("10.0.0.1", "10.0.0.2", IPPROTO_TCP, 20) + pk.tcp(1, 2)
    outer_ip = pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_UDP, 8 + 8 + len(inner))
    frame = pk.ether() + outer_ip + pk.udp(40000, pk.VXLAN_UDP_PORT, 8 + len(inner)) \
        + pk.vxlan(7) + inner
    info = pk.parse_frame(frame)
    assert info.tunnel == "vxlan" and info.inner is not None
    assert info.inner.l4_proto == IPPROTO_TCP
    # inner offsets are absolute
    assert info.inner.l3_off == 14 + 20 + 8 + 8 + 14
    gre = pk.ether() + pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_GRE, 8 + len(inner)) \
        + pk.gre(0x6558, key=5) + inner
    info = pk.parse_frame(gre)
    assert info.tunnel == "gre" and info.l4_len == 8 and info.inner.l4_proto == IPPROTO_TCP


def test_parse_never_raises_on_garbage():
    for data in (b"", b"\x00" * 5, b"\xff" * 14, b"\x00" * 13 + b"\x08\x00" + b"\x45",
                 b"\x00" * 12 + b"\x86\xdd" + b"\x60" * 30):
        info = pk.parse_frame(data)
        assert isinstance(info.l2_len, int)


def test_verify_frame_accepts_and_rejects():
    frame = _tcp_frame()
    assert pk.verify_frame(frame) == []
    bad = bytearray(frame)
    bad[-1] ^= 0x01
    assert any("TCP checksum" in p for p in pk.verify_frame(bytes(bad)))
    bad = bytearray(frame)
    bad[22] ^= 0x01                      # inside the IPv4 header
    assert any("IPv4 header checksum" in p for p in pk.verify_frame(bytes(bad)))


def test_verify_frame_icmp_and_sctp():
    icmp = pk.ether() + pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_ICMP, 12) + pk.icmp(payload=b"abcd")
    assert pk.verify_frame(icmp) == []
    sctp = pk.ether() + pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_SCTP, 32) \
        + pk.sctp(1, 2, chunks=pk.sctp_data(0, 0, 0, 0, b"abcd"))
    assert pk.verify_frame(sctp) == []
    bad = bytearray(sctp)
    bad[-1] ^= 0xFF
    assert any("SCTP CRC" in p for p in pk.verify_frame(bytes(bad)))


def test_verify_frame_skips_zero_udp_checksum_over_ipv4():
    ip = pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_UDP, 12)
    frame = pk.ether() + ip + pk.udp(1, 2, 4) + b"abcd"     # checksum field left at 0
    assert pk.verify_frame(frame) == []


# ---- offload preparation ---------------------------------------------------------------

def test_prepare_offload_inner_and_outer():
    inner_seg = pk.tcp(1, 2, flags=pk.TCP_ACK)
    inner_seg = pk.set_u16(inner_seg, 16,
                           pk.tcp_checksum("10.0.0.1", "10.0.0.2", inner_seg))
    inner = pk.ether() + pk.ipv4("10.0.0.1", "10.0.0.2", IPPROTO_TCP, 20) + inner_seg
    outer_udp = pk.udp(40000, pk.VXLAN_UDP_PORT, 8 + len(inner))
    outer_udp = pk.set_u16(outer_udp, 6, pk.udp_checksum("192.0.2.1", "192.0.2.2",
                                                         outer_udp + pk.vxlan(1) + inner))
    frame = pk.ether() + pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_UDP,
                                 len(outer_udp) + 8 + len(inner)) \
        + outer_udp + pk.vxlan(1) + inner
    assert pk.verify_frame(frame) == []
    info = pk.parse_frame(frame)
    out = pk.prepare_offload(frame, info, ip_checksum=True, l4_checksum=True,
                             outer_ip_checksum=True, outer_udp_checksum=True)
    # outer IPv4 checksum and outer UDP checksum are zeroed
    assert out[info.l3_off + 10:info.l3_off + 12] == b"\x00\x00"
    assert out[info.l4_off + 6:info.l4_off + 8] == b"\x00\x00"
    # inner IPv4 checksum is zeroed, inner TCP carries the pseudo-header checksum
    inner_info = info.inner
    assert out[inner_info.l3_off + 10:inner_info.l3_off + 12] == b"\x00\x00"
    want = pk.pseudo_header_checksum("10.0.0.1", "10.0.0.2", IPPROTO_TCP,
                                     len(out) - inner_info.l4_off)
    assert struct.unpack_from("!H", out, inner_info.l4_off + 16)[0] == want


def test_prepare_offload_sctp_zeroes_crc():
    sctp = pk.sctp(1, 2, chunks=pk.sctp_data(0, 0, 0, 0, b"abcd"))
    frame = pk.ether() + pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_SCTP, len(sctp)) + sctp
    info = pk.parse_frame(frame)
    out = pk.prepare_offload(frame, info, l4_checksum=True)
    assert out[info.l4_off + 8:info.l4_off + 12] == b"\x00\x00\x00\x00"


# ---- Scapy cross-check -------------------------------------------------------------------

@pytest.mark.skipif(_ScapyEther is None, reason="scapy is not installed")
def test_scapy_agrees_on_checksums():
    frames = [
        _tcp_frame(),
        pk.ether() + pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_UDP, 12)
        + pk.set_u16(pk.udp(1, 2, 4), 6, pk.udp_checksum("192.0.2.1", "192.0.2.2", pk.udp(1, 2, 4) + b"abcd"))
        + b"abcd",
        pk.ether() + pk.ipv4("192.0.2.1", "192.0.2.2", IPPROTO_ICMP, 12) + pk.icmp(payload=b"abcd"),
    ]
    for frame in frames:
        pkt = _ScapyEther(frame)
        layers, layer, seen = [], pkt, []
        while layer is not None and not isinstance(layer, bytes):
            names = [f.name for f in layer.fields_desc if f.name in ("chksum", "cksum")]
            if names and layer.__class__.__name__ != "SCTP":
                seen.append((len(layers), names[0], getattr(layer, names[0])))
                setattr(layer, names[0], None)
            layers.append(layer)
            nxt = layer.payload
            if nxt is layer or nxt is None or isinstance(nxt, bytes) or \
                    nxt.__class__.__name__ in ("NoPayload", "Raw"):
                break
            layer = nxt
        rebuilt = _ScapyEther(bytes(pkt))
        layer, index = rebuilt, 0
        while seen and layer is not None and not isinstance(layer, bytes):
            for pos, name, value in [s for s in seen if s[0] == index]:
                assert getattr(layer, name) == value, f"{layer.__class__.__name__}.{name}"
            nxt = layer.payload
            if nxt is layer or nxt is None or isinstance(nxt, bytes) or \
                    nxt.__class__.__name__ in ("NoPayload", "Raw"):
                break
            layer = nxt
            index += 1
