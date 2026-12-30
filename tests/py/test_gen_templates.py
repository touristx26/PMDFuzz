"""Tests for the packet templates: validity, checksums, offload preparation."""

from __future__ import annotations

import random
import struct

import pytest

from pmdfuzz import proto as P
from pmdfuzz.abi import Abi
from pmdfuzz.abi.dpdk_24_11 import IPPROTO_SCTP, IPPROTO_TCP, IPPROTO_UDP
from pmdfuzz.gen import packet as pk
from pmdfuzz.gen import templates as T
from pmdfuzz.model import check_tx, offload
from pmdfuzz.mut.profiles import caps_from_profile, get_profile_by_name

try:
    from scapy.all import Ether as _ScapyEther
except ImportError:      # pragma: no cover - depends on the environment
    _ScapyEther = None

HINIC3 = get_profile_by_name("hinic3")
CAPS = caps_from_profile(HINIC3)
ABI = Abi()

PLAIN = [t for t in T.TEMPLATES.values() if not t.offloads]
OFFLOADED = [t for t in T.TEMPLATES.values() if t.offloads]
SUPPORTED = T.templates_for(CAPS, HINIC3)
_ids = lambda ts: [t.name for t in ts]      # noqa: E731


def _rng(seed: int = 1234) -> random.Random:
    return random.Random(seed)


def _tag_ok(pkt, parsed_off: int, l4_proto: int) -> bool:
    """Truth.payload_off is the parsed payload offset, or 16 bytes later for
    SCTP, where the tag goes after the DATA chunk header."""
    if l4_proto != IPPROTO_SCTP:
        return pkt.truth.payload_off == parsed_off
    chunk = pkt.data[parsed_off:parsed_off + 16]
    return bool(chunk) and chunk[0] == 0 and pkt.truth.payload_off == parsed_off + 16


def structure_problems(pkt, t) -> list:
    """Everything in which Truth and the declared lens disagree with what an
    independent parse of the bytes finds."""
    out = []
    info = pk.parse_frame(pkt.data)
    tr = pkt.truth
    if info.truncated:
        return ["truncated frame"]
    if not t.tunnel:
        if (info.l2_len, info.l3_len, info.l4_len) != (tr.l2_len, tr.l3_len, tr.l4_len):
            out.append(f"lens parsed {(info.l2_len, info.l3_len, info.l4_len)} "
                       f"truth {(tr.l2_len, tr.l3_len, tr.l4_len)}")
        if info.eth_type != tr.eth_type or info.l4_proto != tr.ip_proto:
            out.append("protocols differ")
        if not _tag_ok(pkt, info.payload_off, info.l4_proto):
            out.append(f"payload_off {tr.payload_off} vs parsed {info.payload_off}")
        if info.vlan_tags != tr.vlan_tags:
            out.append(f"vlan tags {info.vlan_tags} vs {tr.vlan_tags}")
        return out
    inner = info.inner
    if info.tunnel != t.tunnel:
        out.append(f"tunnel parsed {info.tunnel!r} want {t.tunnel!r}")
    if inner is None:
        return out + ["inner packet not parsed"]
    if inner.eth_type != tr.eth_type or inner.l4_proto != tr.ip_proto:
        out.append("inner protocols differ")
    if not _tag_ok(pkt, inner.payload_off, inner.l4_proto):
        out.append(f"payload_off {tr.payload_off} vs parsed {inner.payload_off}")
    tunnel_hdr = (inner.l3_off - inner.l2_len) - (info.l4_off + info.l4_len)
    outer_flags = bool(set(t.offloads) & {"OUTER_IPV4_CKSUM", "OUTER_UDP_CKSUM", "TCP_TSO"})
    if not t.offloads:
        if (tr.l2_len, tr.l3_len, tr.l4_len) != (info.l2_len, info.l3_len, info.l4_len):
            out.append("no-offload lens differ from the outer headers")
    elif t.tunnel == "ipip":
        want = (info.l2_len, info.l3_len, info.l2_len + info.l3_len)
        if (tr.outer_l2_len, tr.outer_l3_len, tr.l2_len) != want:
            out.append(f"ipip lens {(tr.outer_l2_len, tr.outer_l3_len, tr.l2_len)} vs {want}")
    elif outer_flags:
        want = (info.l2_len, info.l3_len, info.l4_len + tunnel_hdr + inner.l2_len)
        if (tr.outer_l2_len, tr.outer_l3_len, tr.l2_len) != want:
            out.append(f"outer-offload lens {(tr.outer_l2_len, tr.outer_l3_len, tr.l2_len)} vs {want}")
    else:
        want = info.l2_len + info.l3_len + info.l4_len + tunnel_hdr + inner.l2_len
        if tr.l2_len != want or (tr.outer_l2_len, tr.outer_l3_len) != (0, 0):
            out.append(f"inner-offload l2_len {tr.l2_len} vs {want}")
    if t.offloads and (tr.l3_len, tr.l4_len) != (inner.l3_len, inner.l4_len):
        out.append(f"inner lens {(tr.l3_len, tr.l4_len)} vs {(inner.l3_len, inner.l4_len)}")
    return out


# ---- registry -------------------------------------------------------------------

def test_registry_covers_every_family():
    for kind in ("plain", "vlan", "qinq", "tunnel", "mpls", "pppoe", "jumbo", "tso", "uso", "arp"):
        kinds = [t for t in T.TEMPLATES.values() if t.kind == kind]
        assert kinds, f"no templates of kind {kind}"
        if kind != "arp":
            assert any(t.offloads for t in kinds), f"{kind}: no offloaded variant"
            assert any(not t.offloads for t in kinds), f"{kind}: no non-offloaded variant"
    for name in ("ipv4-tcp", "ipv4-udp", "ipv4-sctp", "ipv4-icmp", "ipv6-tcp", "ipv6-udp",
                 "ipv6-sctp", "ipv6-icmpv6", "vlan-ipv4-tcp", "vlan-insert-ipv4-tcp",
                 "qinq-ipv4-tcp", "qinq-insert-ipv4-tcp", "vxlan-ipv4-tcp", "vxlan-ipv4-tcp-tso",
                 "geneve-ipv4-tcp", "gre-ipv4-tcp", "ipip-ipv4-tcp", "gtpu-ipv4-tcp",
                 "mpls-ipv4-tcp", "pppoe-ipv4-tcp", "jumbo-ipv4-tcp", "ipv4-tcp-tso",
                 "ipv6-tcp-tso", "ipv4-udp-seg", "arp"):
        assert name in T.TEMPLATES
    assert len(T.TEMPLATES) >= 60
    assert all(t.description and t.name for t in T.TEMPLATES.values())


def test_unknown_template_raises():
    with pytest.raises(KeyError):
        T.build_pkt("no-such-template", _rng())


# ---- validity ---------------------------------------------------------------------

@pytest.mark.parametrize("t", PLAIN, ids=_ids(PLAIN))
def test_non_offloaded_templates_have_valid_checksums(t):
    pkt = T.build_pkt(t, _rng())
    assert pk.verify_frame(pkt.data) == []
    assert not pkt.meta.ol_flags


@pytest.mark.parametrize("t", SUPPORTED, ids=_ids(SUPPORTED))
def test_supported_templates_are_valid(t):
    pkt = T.build_pkt(t, _rng(), caps=CAPS, profile=HINIC3)
    cfg = T.port_cfg_for(pkt, CAPS)
    errors = [v for v in check_tx(pkt, cfg) if v.severity == "error"]
    assert errors == [], offload.summarize(errors)
    assert structure_problems(pkt, t) == []
    tr = pkt.truth
    assert (tr.l2_len, tr.l3_len, tr.l4_len) == (pkt.meta.l2_len, pkt.meta.l3_len, pkt.meta.l4_len)
    assert (tr.outer_l2_len, tr.outer_l3_len) == (pkt.meta.outer_l2_len, pkt.meta.outer_l3_len)
    assert tr.template == t.name
    # the configuration enables every offload the flags ask for
    want = ABI.mask("tx_offload", offload.port_offloads_for(pkt.meta.ol_flags))
    assert cfg.tx_offloads & want == want
    assert (cfg.tx_offloads & ~CAPS.tx_offload_capa) == 0


@pytest.mark.parametrize("t", OFFLOADED, ids=_ids(OFFLOADED))
def test_offloaded_templates_carry_the_preparation(t):
    pkt = T.build_pkt(t, _rng())
    info = pk.parse_frame(pkt.data)
    assert not info.truncated
    o = set(t.offloads)
    inner = info.innermost()
    if "IPV4_CKSUM" in o:
        assert pkt.data[inner.l3_off + 10:inner.l3_off + 12] == b"\x00\x00"
    if "TCP_CKSUM" in o or "UDP_CKSUM" in o:
        proto = IPPROTO_TCP if "TCP_CKSUM" in o else IPPROTO_UDP
        field = inner.l4_off + (16 if proto == IPPROTO_TCP else 6)
        want = pk.pseudo_header_checksum(
            pk._l3_addrs(pkt.data, inner)[0], pk._l3_addrs(pkt.data, inner)[1], proto,
            len(pkt.data) - inner.l4_off)
        assert struct.unpack_from("!H", pkt.data, field)[0] == want
    if "SCTP_CKSUM" in o:
        assert pkt.data[inner.l4_off + 8:inner.l4_off + 12] == b"\x00\x00\x00\x00"
    if "OUTER_IPV4_CKSUM" in o:
        assert pkt.data[info.l3_off + 10:info.l3_off + 12] == b"\x00\x00"
    if "OUTER_UDP_CKSUM" in o:
        assert pkt.data[info.l4_off + 6:info.l4_off + 8] == b"\x00\x00"
    if t.inserts_vlan:
        assert pkt.data[12:14] not in (b"\x81\x00", b"\x88\xa8")
        assert pkt.meta.vlan_tci == t.vlan_tci


@pytest.mark.parametrize("t", list(T.TEMPLATES.values()), ids=_ids(list(T.TEMPLATES.values())))
def test_tag_room(t):
    pkt = T.build_pkt(t, _rng())
    assert pkt.tag_off == pkt.truth.payload_off
    assert len(pkt.data) - pkt.tag_off >= P.TAG_LEN
    assert pkt.segs[0].payload[:pkt.tag_off] == pkt.data[:pkt.tag_off]


# ---- specific shapes ------------------------------------------------------------------

def test_tso_templates():
    for name in ("ipv4-tcp-tso", "ipv6-tcp-tso", "vxlan-ipv4-tcp-tso", "jumbo-ipv4-tcp-tso",
                 "vlan-insert-ipv4-tcp-tso"):
        t = T.TEMPLATES[name]
        pkt = T.build_pkt(t, _rng())
        assert pkt.meta.tso_segsz >= 64
        payload = pkt.pkt_len - pkt.truth.payload_off
        assert payload >= 2 * pkt.meta.tso_segsz, name
        assert pkt.meta.ol_flags & ABI.mbuf_tx["TX_TCP_SEG"]
        assert pkt.meta.ol_flags & ABI.mbuf_tx["TX_TCP_CKSUM"]


def test_udp_segmentation_template():
    pkt = T.build_pkt("ipv4-udp-seg", _rng())
    assert pkt.meta.ol_flags & ABI.mbuf_tx["TX_UDP_SEG"]
    assert pkt.meta.tso_segsz >= 64


def test_vlan_and_qinq():
    tagged = T.build_pkt("vlan-ipv4-tcp", _rng())
    assert tagged.data[12:14] == b"\x81\x00" and tagged.meta.l2_len == 18
    qinq = T.build_pkt("qinq-ipv4-tcp", _rng())
    assert qinq.data[12:14] == b"\x88\xa8" and qinq.meta.l2_len == 22
    insert = T.build_pkt("vlan-insert-ipv4-tcp", _rng())
    assert insert.data[12:14] == b"\x08\x00" and insert.meta.l2_len == 14
    assert insert.meta.ol_flags & ABI.mbuf_tx["TX_VLAN"]
    cfg = T.port_cfg_for(insert)
    assert cfg.tx_offloads & ABI.tx_offload["VLAN_INSERT"]
    q = T.build_pkt("qinq-insert-ipv4-tcp", _rng())
    assert q.meta.ol_flags & ABI.mbuf_tx["TX_QINQ"]
    assert T.port_cfg_for(q).tx_offloads & ABI.tx_offload["QINQ_INSERT"]


def test_tunnel_lens_follow_the_pmd_conventions():
    # outer checksum / TSO: l2_len is outer L4 + tunnel header + inner L2
    tso = T.build_pkt("vxlan-ipv4-tcp-tso", _rng())
    assert (tso.meta.outer_l2_len, tso.meta.outer_l3_len) == (14, 20)
    assert tso.meta.l2_len == 8 + 8 + 14
    outer = T.build_pkt("vxlan-ipv4-tcp-outer", _rng())
    assert (outer.meta.outer_l2_len, outer.meta.outer_l3_len, outer.meta.l2_len) == (14, 20, 30)
    # inner checksum only: l2_len is the whole outer stack plus the inner L2
    inner = T.build_pkt("vxlan-ipv4-tcp-cksum", _rng())
    assert (inner.meta.outer_l2_len, inner.meta.outer_l3_len) == (0, 0)
    assert inner.meta.l2_len == 14 + 20 + 8 + 8 + 14
    # IP-in-IP: l2_len is the offset of the inner L3 header
    ipip = T.build_pkt("ipip-ipv4-tcp-cksum", _rng())
    assert (ipip.meta.outer_l2_len, ipip.meta.outer_l3_len, ipip.meta.l2_len) == (14, 20, 34)
    # GRE carries no separate tunnel header
    gre = T.build_pkt("gre-ipv4-tcp-cksum", _rng())
    assert gre.meta.l2_len == 14 + 20 + 8 + 14
    # no offload: the outermost headers
    plain = T.build_pkt("vxlan-ipv4-tcp", _rng())
    assert (plain.meta.l2_len, plain.meta.l3_len, plain.meta.l4_len) == (14, 20, 8)


def test_no_offload_tunnel_has_outer_checksums():
    pkt = T.build_pkt("vxlan-ipv4-tcp", _rng())
    assert pk.verify_frame(pkt.data) == []
    assert pkt.meta.ol_flags == 0


def test_ipv6_extension_headers_are_counted_in_l3_len():
    pkt = T.build_pkt("ipv6-tcp-ext2", _rng())
    assert pkt.meta.l3_len == 40 + 16
    assert pkt.truth.payload_off == 14 + 56 + 20


def test_arp_template():
    pkt = T.build_pkt("arp", _rng())
    assert pkt.truth.eth_type == 0x0806
    assert pkt.meta.l3_len == 28 and pkt.meta.l4_len == 0
    assert len(pkt.data) - pkt.tag_off == P.TAG_LEN


# ---- parameters ---------------------------------------------------------------------------

@pytest.mark.parametrize("shape", [None, "single", "split", "many", "zero", "tail-zero",
                                   "tiny-first", 1, 2, 3, 38, 64, [10, 0, 20]])
def test_segment_shapes_keep_the_bytes(shape):
    pkt = T.build_pkt("ipv4-tcp", _rng(), segs=shape)
    assert b"".join(s.payload for s in pkt.segs) == pkt.data
    assert 1 <= len(pkt.segs) <= P.MAX_SEGS
    if shape == "split":
        assert len(pkt.segs) == 2 and len(pkt.segs[0].payload) == pkt.tag_off
    if shape == "zero":
        assert any(s.kind == P.SegKind.EMPTY for s in pkt.segs)
    if shape == 38:
        assert len(pkt.segs) == 38
    if isinstance(shape, list):
        assert [len(s.payload) for s in pkt.segs] == [10, 0, len(pkt.data) - 10]


def test_segment_shape_errors():
    with pytest.raises(ValueError):
        T.build_pkt("ipv4-tcp", _rng(), segs=65)
    with pytest.raises(ValueError):
        T.build_pkt("ipv4-tcp", _rng(), segs=[10_000, 10_000])
    with pytest.raises(ValueError):
        T.build_pkt("ipv4-tcp", _rng(), segs="nonsense")


def test_payload_length_and_overrides():
    pkt = T.build_pkt("ipv4-tcp", _rng(), payload_len=200, overrides={"nb_segs": 9, "pkt_len": 4000})
    assert pkt.pkt_len == 14 + 20 + 20 + 200
    assert pkt.meta.nb_segs == 9 and pkt.meta.pkt_len == 4000
    assert "pkt_len" in pkt.meta.overrides and "nb_segs" in pkt.meta.overrides
    small = T.build_pkt("ipv4-tcp", _rng(), payload_len=1)
    assert len(small.data) - small.tag_off == P.TAG_LEN       # padded for the tag
    with pytest.raises(KeyError):
        T.build_pkt("ipv4-tcp", _rng(), overrides={"no_such_field": 1})


def test_deterministic():
    a = T.build_pkt("vxlan-ipv4-tcp-tso", _rng(42))
    b = T.build_pkt("vxlan-ipv4-tcp-tso", _rng(42))
    c = T.build_pkt("vxlan-ipv4-tcp-tso", _rng(43))
    assert a == b
    assert a.data != c.data


# ---- capabilities -----------------------------------------------------------------------------

def test_capability_filtering_for_hinic3():
    names = {t.name for t in SUPPORTED}
    # hinic3 has no UDP segmentation offload
    assert "ipv4-udp-seg" not in names and "ipv6-udp-seg" not in names
    # and rejects the GTP tunnel type for offload
    assert "gtpu-ipv4-tcp-cksum" not in names
    assert "gtpu-ipv4-tcp" in names
    with pytest.raises(T.UnsupportedTemplate):
        T.build_pkt("ipv4-udp-seg", _rng(), caps=CAPS)
    with pytest.raises(T.UnsupportedTemplate):
        T.build_pkt("gtpu-ipv4-tcp-cksum", _rng(), caps=CAPS, profile=HINIC3)
    # without capabilities every template builds
    assert len(T.templates_for()) == len(T.TEMPLATES)
    assert T.build_pkt("ipv4-udp-seg", _rng()).meta.ol_flags


def test_port_cfg_for():
    jumbo = T.build_pkt("jumbo-ipv4-tcp-cksum", _rng(), segs="split")
    cfg = T.port_cfg_for(jumbo, CAPS)
    assert cfg.mtu == jumbo.pkt_len - 14 == 8940
    assert cfg.mtu <= CAPS.max_mtu
    assert cfg.tx_offloads & ABI.tx_offload["MULTI_SEGS"]
    assert cfg.tx_offloads & ABI.tx_offload["IPV4_CKSUM"]
    assert cfg.rx_offloads & ABI.rx_offload["IPV4_CKSUM"]
    assert cfg.rx_offloads & ~CAPS.rx_offload_capa == 0
    base = T.port_cfg_for(jumbo, CAPS, base=T.port_cfg_for(jumbo).with_(nb_rx_q=4))
    assert base.nb_rx_q == 4
    plain = T.build_pkt("ipv4-tcp", _rng())
    assert T.port_cfg_for(plain).tx_offloads == 0
    assert T.port_cfg_for(plain).mtu == 1500


def test_set_eth_addresses():
    pkt = T.build_pkt("ipv4-tcp", _rng())
    out = T.set_eth_addresses(pkt, dst="ff:ff:ff:ff:ff:ff", src="02:aa:bb:cc:dd:ee")
    assert out.data[:6] == b"\xff" * 6
    assert out.data[6:12] == bytes.fromhex("02aabbccddee")
    assert out.data[12:] == pkt.data[12:]
    assert pkt.data[:6] != b"\xff" * 6          # the original is untouched


def test_describe():
    text = T.describe(T.TEMPLATES["ipv4-tcp-tso"])
    assert "ipv4-tcp-tso" in text and "TCP_TSO" in text


# ---- Scapy cross-check ---------------------------------------------------------------------------

def _scapy_checksum_mismatches(frame: bytes) -> list:
    pkt = _ScapyEther(frame)
    seen, layers, layer = [], [], pkt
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
    bad, layer, index = [], rebuilt, 0
    while seen and layer is not None and not isinstance(layer, bytes):
        for pos, name, value in [s for s in seen if s[0] == index]:
            if getattr(layer, name) != value:
                bad.append(f"{layer.__class__.__name__}.{name}")
        nxt = layer.payload
        if nxt is layer or nxt is None or isinstance(nxt, bytes) or \
                nxt.__class__.__name__ in ("NoPayload", "Raw"):
            break
        layer = nxt
        index += 1
    return bad


@pytest.mark.skipif(_ScapyEther is None, reason="scapy is not installed")
@pytest.mark.parametrize("t", PLAIN, ids=_ids(PLAIN))
def test_scapy_agrees_with_our_checksums(t):
    pkt = T.build_pkt(t, _rng(7))
    assert _scapy_checksum_mismatches(pkt.data) == []
