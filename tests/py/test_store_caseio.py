"""Lossless case storage: every field survives a round trip, including bits
that have no name in the flag tables."""

from __future__ import annotations

import json
import random

from pmdfuzz import proto as P
from pmdfuzz.model import (Case, DynField, HwDesc, MbufMeta, Op, Pkt, PortCfg, Seg,
                           Truth, TxSpec, serialize)
from pmdfuzz.store import caseio

M64 = (1 << 64) - 1


def _wild_case() -> Case:
    """A case with unnamed bits in every flag field."""
    meta = MbufMeta(
        ol_flags=(1 << 55) | (1 << 11) | (0xD << 45), l2_len=14, l3_len=20, l4_len=20,
        tso_segsz=1460, outer_l2_len=18, outer_l3_len=20, vlan_tci=0x8100,
        vlan_tci_outer=0x88A8, packet_type=0x21, rss=0xDEADBEEF, fdir_lo=1, fdir_hi=2,
        timestamp=M64, userdata=7, userdata2=8, pkt_len=4000, data_len=54, nb_segs=9,
        refcnt=2, port=1, priv_size=16, data_off=128, buf_len=2048,
        dynfields=(DynField(88, 8, 0x1234), DynField(96, 4, 0xFFFFFFFF)))
    pkt = Pkt(
        segs=(Seg(b"\x00" * 54), Seg(b"\xaa" * 1500, data_off=64),
              Seg(b"", kind=P.SegKind.EMPTY, data_len=0),
              Seg(b"\xbb" * 10, buf_len=512, data_len=7)),
        meta=meta, topology=P.Topology.CLONE, repeat=3, tag_off=54, clone_count=4,
        flags=0x4 | P.PKT_F_TAG,
        truth=Truth(l2_len=14, l3_len=20, l4_len=20, outer_l2_len=1, outer_l3_len=2,
                    eth_type=0x0800, ip_proto=6, outer_eth_type=0x0800, payload_off=54,
                    vlan_tags=2, template="t"))
    return Case(
        case_id=(1 << 63) + 5,
        cfg=PortCfg(mtu=9000, rx_offloads=(1 << 21) | (1 << 40),
                    tx_offloads=(1 << 22) | (1 << 5), nb_rx_q=2, nb_tx_q=3,
                    nb_rx_desc=2048, nb_tx_desc=512, rx_free_thresh=64,
                    tx_free_thresh=32, tx_rs_thresh=16, lpbk_mode=1, adv_flags=1, pvid=7,
                    inner_vlan_tpid=0x88A8, rx_drop_en=1, rss_hf=(1 << 40) | (1 << 2),
                    max_lro_pkt_size=4096, flags=0x8),
        pkts=(pkt,),
        ops=(Op(P.Opcode.MTU_SET, b"\xdc\x05\x00\x00"),
             Op(P.Opcode.FLOW_CREATE, b"\x01" * 37, 2), Op(250, b"", 1)),
        hw=(HwDesc(P.HwKind.CQE, b"\x5a" * 64), HwDesc(P.HwKind.FILL, b"\x00" * 3, 1)),
        role=P.Role.ECHO,
        tx=TxSpec(queue=1, cycles=3, gap_us=10, drain_us=5000, flags=0x8),
        flags=0x100 | P.CASE_F_CAPTURE_FULL, timeout_us=20000, expect_pkts=4,
        tag_lo=1, tag_hi=M64, hw_flags=0x2, name="wild",
        provenance={"seed": 1, "mutators": ["a", "b"], "parent": None})


def _random_case(rng: random.Random, case_id: int) -> Case:
    segs = tuple(
        Seg(bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 120))),
            kind=P.SegKind.EMPTY if rng.random() < 0.2 else P.SegKind.DATA,
            data_off=rng.choice([None, 0, 64]), buf_len=rng.choice([None, 0, 2048]),
            data_len=rng.choice([None, 0, 1]))
        for _ in range(rng.randint(1, 5)))
    meta = MbufMeta(
        ol_flags=rng.getrandbits(64), l2_len=rng.randint(0, 127),
        l3_len=rng.randint(0, 511), l4_len=rng.randint(0, 255),
        tso_segsz=rng.choice([0, 1460]), outer_l2_len=rng.randint(0, 20),
        outer_l3_len=rng.randint(0, 40), vlan_tci=rng.getrandbits(16),
        vlan_tci_outer=rng.getrandbits(16), packet_type=rng.getrandbits(32),
        rss=rng.getrandbits(32), fdir_lo=rng.getrandbits(32), fdir_hi=rng.getrandbits(32),
        timestamp=rng.getrandbits(64), userdata=rng.getrandbits(64),
        userdata2=rng.getrandbits(64), pkt_len=rng.choice([None, 0, 65536]),
        data_len=rng.choice([None, 0, 1500]), nb_segs=rng.choice([None, 0, 38, 255]),
        refcnt=rng.choice([None, 0, 65535]), port=rng.choice([None, 3]),
        priv_size=rng.choice([None, 64]), data_off=rng.choice([None, 128]),
        buf_len=rng.choice([None, 2048]),
        dynfields=tuple(DynField(rng.randint(0, 200), rng.choice([1, 2, 4, 8]),
                                 rng.getrandbits(64))
                        for _ in range(rng.randint(0, 3))))
    return Case(
        case_id=case_id,
        cfg=PortCfg(mtu=rng.choice([0, 1500, 9600]), tx_offloads=rng.getrandbits(30),
                    rx_offloads=rng.getrandbits(30), nb_rx_q=rng.randint(0, 4),
                    nb_tx_q=rng.randint(0, 4), nb_rx_desc=rng.choice([0, 128]),
                    nb_tx_desc=rng.choice([0, 128]), rx_free_thresh=rng.randint(0, 64),
                    tx_free_thresh=rng.randint(0, 64), tx_rs_thresh=rng.randint(0, 64),
                    lpbk_mode=rng.randint(0, 2), adv_flags=rng.randint(0, 7),
                    pvid=rng.getrandbits(16), inner_vlan_tpid=rng.getrandbits(16),
                    rx_drop_en=rng.randint(0, 1), rss_hf=rng.getrandbits(32),
                    max_lro_pkt_size=rng.getrandbits(32), flags=rng.randint(0, 15)),
        pkts=(Pkt(segs=segs, meta=meta, topology=rng.randint(0, 3),
                  repeat=rng.randint(0, 5), tag_off=rng.choice([None, 0, 42]),
                  clone_count=rng.randint(0, 3), flags=rng.randint(0, 15)),),
        ops=tuple(Op(rng.randint(0, 60), bytes(rng.getrandbits(8)
                                               for _ in range(rng.randint(0, 40))),
                     rng.randint(0, 3)) for _ in range(rng.randint(0, 3))),
        hw=tuple(HwDesc(rng.randint(0, 2), bytes(rng.getrandbits(8)
                                                 for _ in range(rng.randint(0, 80))),
                        rng.randint(0, 3)) for _ in range(rng.randint(0, 2))),
        role=rng.randint(0, 5),
        tx=TxSpec(queue=rng.randint(0, 3), cycles=rng.randint(0, 4),
                  gap_us=rng.getrandbits(20), drain_us=rng.getrandbits(20),
                  flags=rng.randint(0, 15)),
        flags=rng.getrandbits(10), timeout_us=rng.getrandbits(24),
        expect_pkts=rng.getrandbits(16), hw_flags=rng.randint(0, 3),
        tag_lo=rng.choice([None, 1]), tag_hi=rng.choice([None, 99]))


def test_wild_case_round_trips():
    case = _wild_case()
    d = caseio.to_dict(case)
    assert json.loads(json.dumps(d)) == d                 # plain JSON, nothing exotic
    # named bits by name, the unnamed bit 11 as bitN
    assert set(d["pkts"][0]["mbuf"]["ol_flags"]) == {"TX_IPV4", "TX_TUNNEL_IP", "bit11"}
    assert caseio.from_dict(d) == case
    assert caseio.loads(caseio.dumps(case)) == case
    assert caseio.loads(caseio.dumps(case, indent=1)) == case


def test_random_cases_round_trip():
    rng = random.Random(11)
    for case_id in range(1, 41):
        case = _random_case(rng, case_id)
        assert caseio.loads(caseio.dumps(case)) == case, case_id


def test_file_round_trip(tmp_path):
    case = _wild_case()
    path = tmp_path / "case.json"
    caseio.save(str(path), case)
    assert caseio.load(str(path)) == case


def test_case_without_raw_section_still_loads():
    case = Case(case_id=1, cfg=PortCfg(mtu=1500),
                pkts=(Pkt(segs=(Seg(b"\x00" * 20),), meta=MbufMeta(ol_flags=1 << 55)),))
    d = serialize.case_to_dict(case)
    assert caseio.from_dict(d) == case


def test_model_serializer_is_lossless_for_unnamed_bits():
    """There is one case format: caseio is the storage spelling of serialize."""
    case = _wild_case()
    back = serialize.case_from_dict(json.loads(json.dumps(serialize.case_to_dict(case))))
    assert back == case
    assert caseio.to_dict(case) == serialize.case_to_dict(case)
