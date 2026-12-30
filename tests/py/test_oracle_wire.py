"""Wire reference model: what the PMD should put on the wire."""

from __future__ import annotations

import random
import struct

import pytest

from pmdfuzz.abi import Abi
from pmdfuzz.model import MbufMeta, Pkt, PortCfg, Seg, Truth
from pmdfuzz.oracle import wire as W

ABI = Abi()


# ---- independent checksums, written without the module under test ----------

def ones_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def ip_checksum(header: bytes) -> int:
    return (~ones_sum(header[:10] + b"\x00\x00" + header[12:])) & 0xFFFF


def l4_checksum(src: bytes, dst: bytes, proto: int, segment: bytes, field: int) -> int:
    """Checksum of a segment whose checksum field (offset ``field``) reads as zero."""
    segment = segment[:field] + b"\x00\x00" + segment[field + 2:]
    if len(src) == 4:
        pseudo = src + dst + bytes((0, proto)) + struct.pack(">H", len(segment))
    else:
        pseudo = src + dst + struct.pack(">I", len(segment)) + b"\x00\x00\x00" + bytes((proto,))
    return (~ones_sum(pseudo + segment)) & 0xFFFF


# ---- packet builders -------------------------------------------------------

SRC4, DST4 = b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02"
SRC6 = bytes.fromhex("20010db8000000000000000000000001")
DST6 = bytes.fromhex("20010db8000000000000000000000002")


def eth(ethertype: int = 0x0800) -> bytes:
    return bytes.fromhex("001122334455") + bytes.fromhex("66778899aabb") + struct.pack(">H", ethertype)


def ipv4(proto: int, payload_len: int, src: bytes = SRC4, dst: bytes = DST4,
         ident: int = 0, checksum: int | None = None) -> bytes:
    h = bytes((0x45, 0)) + struct.pack(">HHHBBH", 20 + payload_len, ident, 0x4000,
                                       64, proto, 0) + src + dst
    value = ip_checksum(h) if checksum is None else checksum
    return h[:10] + struct.pack(">H", value) + h[12:]


def ipv6(nxt: int, payload_len: int, src: bytes = SRC6, dst: bytes = DST6) -> bytes:
    return struct.pack(">IHBB", 6 << 28, payload_len, nxt, 64) + src + dst


def tcp(payload: bytes = b"", seq: int = 1000, flags: int = 0x18, checksum: int = 0) -> bytes:
    return struct.pack(">HHIIBBHHH", 1234, 80, seq, 0, 0x50, flags, 0xFFFF,
                       checksum, 0) + payload


def udp(payload: bytes = b"", checksum: int = 0) -> bytes:
    return struct.pack(">HHHH", 1234, 53, 8 + len(payload), checksum) + payload


def sctp(chunks: bytes = b"") -> bytes:
    return struct.pack(">HHII", 1234, 5000, 0x12345678, 0) + chunks


def pkt(data: bytes, meta: MbufMeta, tag_off: int | None = None,
        truth: Truth | None = None) -> Pkt:
    return Pkt(segs=(Seg(data),), meta=meta, tag_off=tag_off, truth=truth)


def tcp_meta(**kw) -> MbufMeta:
    base = dict(l2_len=14, l3_len=20, l4_len=20)
    base.update(kw)
    return MbufMeta(**base)


def flags(*names: str) -> int:
    return ABI.mask("mbuf_tx", names)


def port(*names: str, **kw) -> PortCfg:
    return PortCfg(tx_offloads=ABI.mask("tx_offload", names), **kw)


# The 54-byte TCP SYN packet of the hand computation in the comments:
#   IPv4 header checksum 0x26ce, TCP checksum 0x92d6.
HAND_TCP = (bytes.fromhex("00112233445566778899aabb0800")
            + bytes.fromhex("4500002800004000400626ce0a0000010a000002")
            + struct.pack(">HHIIBBHHH", 1234, 80, 1000, 0, 0x50, 0x02, 0xFFFF, 0x92D6, 0))
assert len(HAND_TCP) == 54 and HAND_TCP[24:26] == b"\x26\xce" and HAND_TCP[50:52] == b"\x92\xd6"
HAND_TCP_ZEROED = (HAND_TCP[:24] + b"\x00\x00" + HAND_TCP[26:50] + b"\x00\x00" + HAND_TCP[52:])


# ---- checksums -------------------------------------------------------------

def test_ipv4_checksum_rfc1071_vector():
    header = bytes.fromhex("45000073000040004011b861c0a80001c0a800c7")
    assert W.ipv4_checksum(header) == 0xB861
    assert W.ipv4_checksum(header[:10] + b"\x00\x00" + header[12:]) == 0xB861


def test_crc32c_check_value():
    assert (W.crc32c(b"123456789") ^ 0xFFFFFFFF) == 0xE3069283


def test_sctp_checksum_is_stored_little_endian():
    packet = sctp(b"\x00\x00\x00\x03\x00\x00\x00\x08" + b"\x01" * 16)
    value = W.sctp_checksum(packet)
    assert struct.pack("<I", value) == struct.pack("<I", (~W.crc32c(packet[:8] + b"\x00" * 4 + packet[12:])) & 0xFFFFFFFF)
    with pytest.raises(ValueError):
        W.sctp_checksum(b"\x00" * 4)


# ---- no offload ------------------------------------------------------------

def test_no_offload_is_the_identity():
    p = pkt(HAND_TCP, tcp_meta(), tag_off=54)
    assert W.predict_wire(p, PortCfg()) == [HAND_TCP]


def test_multi_segment_bytes_are_concatenated():
    l4 = tcp(b"A" * 40)
    data = eth() + ipv4(6, len(l4)) + l4
    p = Pkt(segs=(Seg(data[:54]), Seg(data[54:]), Seg(b"")), meta=tcp_meta())
    assert W.predict_wire(p, PortCfg()) == [data]


# ---- checksum offloads -----------------------------------------------------

def test_ip_and_tcp_checksum_offload_match_hand_computed_bytes():
    p = pkt(HAND_TCP_ZEROED, tcp_meta(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM")),
            tag_off=54)
    out = W.predict_wire(p, port("IPV4_CKSUM", "TCP_CKSUM"))
    assert out == [HAND_TCP]


def test_checksum_offload_ignores_what_the_application_left_in_the_fields():
    wrong = bytearray(HAND_TCP)
    wrong[24:26] = b"\xde\xad"
    wrong[50:52] = b"\xbe\xef"
    p = pkt(bytes(wrong), tcp_meta(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM")))
    out = W.predict_wire(p, port("IPV4_CKSUM", "TCP_CKSUM"))
    assert out == [HAND_TCP]


def test_ip_checksum_alone_leaves_the_tcp_checksum_alone():
    p = pkt(HAND_TCP_ZEROED, tcp_meta(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM")))
    out = W.predict_wire(p, port("IPV4_CKSUM"))
    assert out is not None
    assert out[0][24:26] == HAND_TCP[24:26]
    assert out[0][50:52] == b"\x00\x00"


def test_udp_checksum_offload():
    l4 = udp(b"B" * 20)
    data = eth() + ipv4(17, len(l4)) + l4
    meta = MbufMeta(l2_len=14, l3_len=20, l4_len=8,
                    ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_UDP_CKSUM"))
    out = W.predict_wire(pkt(data, meta), port("IPV4_CKSUM", "UDP_CKSUM"))
    assert out is not None
    want = l4_checksum(SRC4, DST4, 17, out[0][34:], 6)
    assert struct.unpack(">H", out[0][40:42])[0] == want != 0
    assert struct.unpack(">H", out[0][24:26])[0] == ip_checksum(out[0][14:34])


def test_udp_checksum_of_zero_is_sent_as_all_ones():
    # find a payload whose completed checksum is zero
    for value in range(0x10000):
        l4 = udp(struct.pack(">H", value))
        if l4_checksum(SRC4, DST4, 17, l4, 6) == 0:
            break
    else:                                           # pragma: no cover
        pytest.skip("no payload gives a zero checksum")
    data = eth() + ipv4(17, len(l4)) + l4
    meta = MbufMeta(l2_len=14, l3_len=20, l4_len=8,
                    ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_UDP_CKSUM"))
    out = W.predict_wire(pkt(data, meta), port("IPV4_CKSUM", "UDP_CKSUM"))
    assert out is not None and out[0][40:42] == b"\xff\xff"


def test_sctp_checksum_offload():
    chunks = b"\x00\x00\x00\x03\x00\x00\x00\x08" + b"\x01" * 16
    l4 = sctp(chunks)
    data = eth() + ipv4(132, len(l4)) + l4
    meta = MbufMeta(l2_len=14, l3_len=20, l4_len=12,
                    ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_SCTP_CKSUM"))
    out = W.predict_wire(pkt(data, meta), port("IPV4_CKSUM", "SCTP_CKSUM"))
    assert out is not None
    segment = out[0][34:]
    want = (~W.crc32c(segment[:8] + b"\x00" * 4 + segment[12:])) & 0xFFFFFFFF
    assert struct.unpack("<I", out[0][42:46])[0] == want


def test_ipv6_tcp_checksum_offload():
    l4 = tcp(b"A" * 40)
    data = eth(0x86DD) + ipv6(6, len(l4)) + l4
    meta = tcp_meta(l3_len=40, ol_flags=flags("TX_IPV6", "TX_TCP_CKSUM"))
    out = W.predict_wire(pkt(data, meta), port("TCP_CKSUM"))
    assert out is not None
    assert out[0][70:72] == struct.pack(">H", l4_checksum(SRC6, DST6, 6, out[0][54:], 16))
    assert out[0][14:54] == data[14:54]            # the IPv6 header is untouched


# ---- segmentation ----------------------------------------------------------

def _tso_pkt(payload: bytes, segsz: int, base_flags: int = 0x18) -> Pkt:
    l4 = tcp(payload, flags=base_flags)
    data = eth() + ipv4(6, len(l4)) + l4
    meta = tcp_meta(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM", "TX_TCP_SEG"),
                    tso_segsz=segsz)
    return pkt(data, meta, tag_off=54,
               truth=Truth(l2_len=14, l3_len=20, l4_len=20, eth_type=0x0800,
                           ip_proto=6, payload_off=54))


def _check_tcp_frame(frame: bytes) -> None:
    assert struct.unpack(">H", frame[16:18])[0] == len(frame) - 14
    assert struct.unpack(">H", frame[24:26])[0] == ip_checksum(frame[14:34])
    assert struct.unpack(">H", frame[50:52])[0] == l4_checksum(SRC4, DST4, 6, frame[34:], 16)


def test_tso_splits_the_payload_and_fixes_every_frame():
    pred = W.predict_wire_ex(_tso_pkt(b"A" * 100, 40), port("IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO"))
    assert pred is not None and len(pred.frames) == 3
    frames = [f.data for f in pred.frames]
    assert [len(f) for f in frames] == [94, 94, 74]
    assert [struct.unpack(">I", f[38:42])[0] for f in frames] == [1000, 1040, 1080]
    assert [f[47] for f in frames] == [0x10, 0x10, 0x18]      # PSH only on the last
    assert [f[54:] for f in frames] == [b"A" * 40, b"A" * 40, b"A" * 20]
    for frame in frames:
        _check_tcp_frame(frame)


def test_tso_keeps_fin_on_the_last_segment_only():
    pred = W.predict_wire_ex(_tso_pkt(b"A" * 100, 40, base_flags=0x19),
                             port("IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO"))
    assert pred is not None
    assert [f.data[47] for f in pred.frames] == [0x10, 0x10, 0x19]


def test_tso_without_payload_is_one_frame():
    pred = W.predict_wire_ex(_tso_pkt(b"", 1460), port("IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO"))
    assert pred is not None and len(pred.frames) == 1 and len(pred.frames[0].data) == 54


def test_tso_tag_lives_in_the_first_segment_only():
    pred = W.predict_wire_ex(_tso_pkt(b"A" * 100, 40), port("IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO"))
    assert pred is not None
    assert [f.tag_off for f in pred.frames] == [54, None, None]
    # the IP id and the TCP flags byte are the hardware's to choose
    assert (18, 2) in pred.frames[0].dont_care and (47, 1) in pred.frames[0].dont_care


def test_tso_over_ipv6():
    l4 = tcp(b"A" * 60)
    data = eth(0x86DD) + ipv6(6, len(l4)) + l4
    meta = tcp_meta(l3_len=40, ol_flags=flags("TX_IPV6", "TX_TCP_CKSUM", "TX_TCP_SEG"),
                    tso_segsz=32)
    pred = W.predict_wire_ex(pkt(data, meta), port("TCP_CKSUM", "TCP_TSO"))
    assert pred is not None and [len(f.data) for f in pred.frames] == [106, 102]
    for f in pred.frames:
        assert struct.unpack(">H", f.data[18:20])[0] == len(f.data) - 54
        assert struct.unpack(">H", f.data[70:72])[0] == l4_checksum(SRC6, DST6, 6, f.data[54:], 16)


def test_udp_segmentation():
    l4 = udp(b"B" * 100)
    data = eth() + ipv4(17, len(l4)) + l4
    meta = MbufMeta(l2_len=14, l3_len=20, l4_len=8, tso_segsz=40,
                    ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_UDP_CKSUM", "TX_UDP_SEG"))
    pred = W.predict_wire_ex(pkt(data, meta, tag_off=42),
                             port("IPV4_CKSUM", "UDP_CKSUM", "UDP_TSO"))
    assert pred is not None and [len(f.data) for f in pred.frames] == [82, 82, 62]
    for f in pred.frames:
        frame = f.data
        assert struct.unpack(">H", frame[38:40])[0] == len(frame) - 34
        assert struct.unpack(">H", frame[40:42])[0] == l4_checksum(SRC4, DST4, 17, frame[34:], 6)


def test_udp_segmentation_without_checksum_keeps_zero():
    l4 = udp(b"B" * 100)
    data = eth() + ipv4(17, len(l4)) + l4
    meta = MbufMeta(l2_len=14, l3_len=20, l4_len=8, tso_segsz=40,
                    ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_UDP_SEG"))
    # segmentation without the checksum offload is not something the model knows
    assert W.predict_wire(pkt(data, meta), port("IPV4_CKSUM", "UDP_TSO")) is None


# ---- VLAN ------------------------------------------------------------------

def test_vlan_insert():
    p = pkt(HAND_TCP, tcp_meta(ol_flags=flags("TX_VLAN"), vlan_tci=0x2064), tag_off=54)
    pred = W.predict_wire_ex(p, port("VLAN_INSERT"))
    assert pred is not None
    frame = pred.frames[0].data
    assert frame == HAND_TCP[:12] + struct.pack(">HH", 0x8100, 0x2064) + HAND_TCP[12:]
    assert pred.frames[0].tag_off == 58 and pred.inserted == 4


def test_qinq_insert_uses_the_port_pvid_for_the_outer_tag():
    p = pkt(HAND_TCP, tcp_meta(ol_flags=flags("TX_VLAN", "TX_QINQ"), vlan_tci=0x2064),
            tag_off=54)
    pred = W.predict_wire_ex(p, port("VLAN_INSERT", "QINQ_INSERT", pvid=100))
    assert pred is not None
    assert pred.frames[0].data[:22] == (HAND_TCP[:12] + struct.pack(">HHHH", 0x88A8, 100,
                                                                    0x8100, 0x2064) + HAND_TCP[12:14])
    assert pred.frames[0].tag_off == 62
    assert W.predict_wire(p, port("VLAN_INSERT", "QINQ_INSERT")) is None   # no pvid


def test_vlan_tag_is_inserted_in_every_tso_segment():
    p = _tso_pkt(b"A" * 100, 40).with_(meta=_tso_pkt(b"A" * 100, 40).meta.with_(
        ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM", "TX_TCP_SEG", "TX_VLAN"),
        vlan_tci=0x0064))
    pred = W.predict_wire_ex(p, port("IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO", "VLAN_INSERT"))
    assert pred is not None and len(pred.frames) == 3
    for f in pred.frames:
        assert f.data[12:16] == struct.pack(">HH", 0x8100, 0x0064)
    assert [f.tag_off for f in pred.frames] == [58, None, None]


# ---- tunnels ---------------------------------------------------------------

def test_outer_checksums_are_completed_when_the_outer_headers_are_in_the_mbuf():
    inner_l4 = tcp(b"A" * 20)
    inner = ipv4(6, len(inner_l4)) + inner_l4
    outer = eth() + ipv4(4, len(inner), src=b"\xc0\xa8\x01\x01", dst=b"\xc0\xa8\x01\x02",
                         checksum=0)
    data = outer + inner
    meta = MbufMeta(l2_len=0, l3_len=20, l4_len=20, outer_l2_len=14, outer_l3_len=20,
                    ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM",
                                   "TX_OUTER_IPV4", "TX_OUTER_IP_CKSUM"))
    out = W.predict_wire(pkt(data, meta),
                         port("IPV4_CKSUM", "TCP_CKSUM", "OUTER_IPV4_CKSUM"))
    assert out is not None
    assert struct.unpack(">H", out[0][24:26])[0] == ip_checksum(out[0][14:34])
    assert struct.unpack(">H", out[0][44:46])[0] == ip_checksum(out[0][34:54])
    assert struct.unpack(">H", out[0][70:72])[0] == l4_checksum(SRC4, DST4, 6, out[0][54:], 16)


def test_tunnel_type_flag_is_not_modelled():
    l4 = tcp(b"A" * 20)
    data = eth() + ipv4(6, len(l4)) + l4
    meta = tcp_meta(ol_flags=flags("TX_TUNNEL_VXLAN"))
    assert W.predict_wire(pkt(data, meta), port("VXLAN_TNL_TSO")) is None


def test_parse_packet_sees_through_vxlan():
    inner_l4 = udp(b"x" * 10)
    inner = eth() + ipv4(17, len(inner_l4)) + inner_l4
    vxlan = b"\x08\x00\x00\x00\x00\x00\x2a\x00"
    outer_l4 = struct.pack(">HHHH", 40000, 4789, 8 + len(vxlan) + len(inner), 0)
    data = eth() + ipv4(17, len(outer_l4) + len(vxlan) + len(inner)) + outer_l4 + vxlan + inner
    parsed = W.parse_packet(data)
    assert parsed is not None
    inner_stack, outer_stack = parsed
    assert outer_stack is not None and outer_stack.tunnel == "vxlan"
    assert inner_stack.l2_len == 14 and inner_stack.l3.length == 20 and inner_stack.l4_len == 8
    assert inner_stack.l4_proto == 17 and inner_stack.payload_off == 42 + 8 + 14 + 20 + 8


# ---- what cannot be predicted ----------------------------------------------

def test_flag_without_the_port_offload_is_unpredictable():
    p = pkt(HAND_TCP_ZEROED, tcp_meta(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM")))
    assert W.predict_wire(p, PortCfg()) is None
    assert W.predict_wire(p, port("TCP_CKSUM")) is None


def test_unsupported_by_the_pmd_is_unpredictable():
    from pmdfuzz.model import PortCaps
    caps = PortCaps(tx_offload_capa=ABI.mask("tx_offload", ["IPV4_CKSUM"]))
    p = pkt(HAND_TCP_ZEROED, tcp_meta(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM")))
    assert W.predict_wire(p, port("IPV4_CKSUM", "TCP_CKSUM"), caps) is None


def test_inconsistent_lengths_are_unpredictable():
    l4 = tcp(b"A" * 20)
    data = eth() + ipv4(6, len(l4)) + l4
    meta = tcp_meta(ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM"))
    cfg = port("IPV4_CKSUM", "TCP_CKSUM")
    bad_total = bytearray(data)
    bad_total[16:18] = b"\x00\x50"                 # total_length says 80, there are 74
    assert W.predict_wire(pkt(bytes(bad_total), meta), cfg) is None
    wrong_lens = meta.with_(l3_len=24)
    assert W.predict_wire(pkt(data, wrong_lens), cfg) is None
    forced = meta.with_(pkt_len=9999)
    assert W.predict_wire(pkt(data, forced), cfg) is None
    forced_segs = meta.with_(nb_segs=3)
    assert W.predict_wire(pkt(data, forced_segs), cfg) is None
    bad_seg = Pkt(segs=(Seg(data, data_len=10),), meta=meta)
    assert W.predict_wire(bad_seg, cfg) is None


def test_contradictory_flags_are_unpredictable():
    l4 = udp(b"B" * 20)
    data = eth() + ipv4(17, len(l4)) + l4
    cfg = port("IPV4_CKSUM", "TCP_CKSUM")
    # TCP checksum flag on a UDP packet
    meta = MbufMeta(l2_len=14, l3_len=20, l4_len=8,
                    ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM"))
    assert W.predict_wire(pkt(data, meta), cfg) is None
    # TX_IPV4 on an IPv6 packet
    meta6 = tcp_meta(ol_flags=flags("TX_IPV4", "TX_TCP_CKSUM"))
    data6 = eth(0x86DD) + ipv6(6, 20) + tcp()
    assert W.predict_wire(pkt(data6, meta6), port("TCP_CKSUM")) is None
    # both IP versions at once
    both = tcp_meta(ol_flags=flags("TX_IPV4", "TX_IPV6", "TX_TCP_CKSUM"))
    assert W.predict_wire(pkt(HAND_TCP, both), port("TCP_CKSUM")) is None


def test_tso_edge_cases_are_unpredictable():
    cfg = port("IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO")
    zero = _tso_pkt(b"A" * 100, 40).with_(meta=_tso_pkt(b"A" * 100, 40).meta.with_(tso_segsz=0))
    assert W.predict_wire(zero, cfg) is None
    no_cksum = _tso_pkt(b"A" * 100, 40).with_(meta=_tso_pkt(b"A" * 100, 40).meta.with_(
        ol_flags=flags("TX_IPV4", "TX_IP_CKSUM", "TX_TCP_SEG")))
    assert W.predict_wire(no_cksum, cfg) is None


def test_truth_must_agree_with_the_bytes():
    p = _tso_pkt(b"A" * 100, 40)
    lying = p.with_(truth=Truth(l2_len=14, l3_len=20, l4_len=20, eth_type=0x0800,
                                ip_proto=17, payload_off=54))
    assert W.predict_wire(lying, port("IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO")) is None


def test_garbage_never_raises():
    rng = random.Random(3)
    for _ in range(500):
        data = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 80)))
        meta = MbufMeta(l2_len=rng.randint(0, 20), l3_len=rng.randint(0, 60),
                        l4_len=rng.randint(0, 40), tso_segsz=rng.choice((0, 1, 1460)),
                        ol_flags=rng.getrandbits(64))
        cfg = PortCfg(tx_offloads=rng.getrandbits(22), rx_offloads=rng.getrandbits(21))
        assert W.predict_wire(pkt(data, meta), cfg) is None or True


def test_non_ip_and_unknown_l4_are_unpredictable():
    arp = eth(0x0806) + b"\x00" * 28
    assert W.predict_wire(pkt(arp, MbufMeta(l2_len=14)), PortCfg()) is None
    l4 = b"\x00" * 8
    data = eth() + ipv4(253, len(l4)) + l4              # experimental protocol
    assert W.predict_wire(pkt(data, MbufMeta(l2_len=14, l3_len=20, l4_len=8)),
                          PortCfg()) is None


# ---- receiver side ---------------------------------------------------------

def test_strip_and_count_tags():
    tagged = HAND_TCP[:12] + struct.pack(">HH", 0x8100, 0x0064) + HAND_TCP[12:]
    double = HAND_TCP[:12] + struct.pack(">HHHH", 0x88A8, 100, 0x8100, 0x0064) + HAND_TCP[12:]
    assert W.count_tags(HAND_TCP) == 0
    assert W.count_tags(tagged) == 1 and W.count_tags(double) == 2
    assert W.strip_tags(tagged, 1) == HAND_TCP
    assert W.strip_tags(double, 1) == tagged
    assert W.strip_tags(double, 2) == HAND_TCP
    assert W.strip_tags(double, 5) == HAND_TCP


def test_rx_strip_count_follows_the_port_configuration():
    rx = ABI.rx_offload
    assert W.rx_strip_count(PortCfg(), ABI) == 0
    assert W.rx_strip_count(PortCfg(rx_offloads=rx["VLAN_STRIP"]), ABI) == 1
    assert W.rx_strip_count(PortCfg(rx_offloads=rx["VLAN_STRIP"] | rx["QINQ_STRIP"]), ABI) == 2
