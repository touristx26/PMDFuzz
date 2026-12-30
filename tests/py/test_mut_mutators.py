"""Per-mutator tests: what each mutator changes and what it leaves alone."""

from __future__ import annotations

import random
import struct

from pmdfuzz import proto as P
from pmdfuzz.abi import Abi
from pmdfuzz.gen import packet as pk
from pmdfuzz.gen import templates as T
from pmdfuzz.model import Case, TxSpec, check_tx, make_op
from pmdfuzz.mut.base import TAG_LEN, MutContext, header_len
from pmdfuzz.mut.bytes import (BitFlip, ByteSet, ChecksumBreak, ChunkDup, Extend,
                               FieldMutate, PayloadPattern, Truncate, field_table)
from pmdfuzz.mut.config import (Lpbk, LroSize, Mtu, OffloadToggle, QueueCount,
                                QueueDepth, Reconfig, RssHf, RxOffloadSet, Threshold,
                                VlanConf)
from pmdfuzz.mut.meta import (DynFieldWrite, FlagTweak, ForceFields, HashFields,
                              LengthTweak, OffloadStrip, OffloadSwapL4, PacketType,
                              TsoSegsz, VlanTci)
from pmdfuzz.mut.profiles import caps_from_profile, get_profile_by_name
from pmdfuzz.mut.seq import (DevCycle, FlowOps, MacOps, MbufOps, MtuSet, OpClear,
                             OpDrop, OpDup, OpShuffle, PfcEeprom, QueryOps, RssHash,
                             RssReta, UdpTunnelPort, VlanFilter, VlanOffload, VlanTpid)
from pmdfuzz.mut.topo import (BufLen, Burst, FirstSegShort, Headroom, MergeSegs,
                              NbSegsLie, Resplit, SegDataLen, SegShuffle, Topology,
                              ZeroLenSeg)

ABI = Abi()
HINIC3 = get_profile_by_name("hinic3")
CAPS = caps_from_profile(HINIC3)


def ctx(seed: int = 1) -> MutContext:
    return MutContext(rng=random.Random(seed), caps=CAPS, profile=HINIC3)


def seed_case(template: str, shape="single", seed: int = 5) -> Case:
    pkt = T.build_pkt(template, random.Random(seed), caps=CAPS, profile=HINIC3,
                      segs=shape)
    return Case(case_id=1, cfg=T.port_cfg_for(pkt, CAPS), pkts=(pkt,),
                role=P.Role.TX, tx=TxSpec(), name=template)


def runs(mutator, case: Case, n: int = 60) -> list:
    return [mutator.mutate(case, ctx(seed)) for seed in range(n)]


def last_step(out: Case) -> dict:
    return out.provenance["steps"][-1]


def changed_only(outs: list, case: Case) -> list:
    """The outputs in which the mutator actually changed something."""
    return [o for o in outs if o is not case]


# ---- metadata -------------------------------------------------------------------

def test_flag_tweak():
    case = seed_case("ipv4-tcp-cksum")
    outs = runs(FlagTweak(), case)
    changed = [o for o in outs if o is not case]
    assert len(changed) >= 45
    for o in changed:
        assert o.pkts[0].meta.ol_flags != case.pkts[0].meta.ol_flags
        assert last_step(o)["mutator"] == "flag_tweak"
    kinds = {last_step(o)["what"].split()[0] for o in changed}
    assert len(kinds) >= 4


def test_length_tweak_respects_bitfield_widths():
    case = seed_case("ipv4-tcp")
    for o in runs(LengthTweak(), case, 100):
        m = o.pkts[0].meta
        assert 0 <= m.l2_len <= 0x7F and 0 <= m.l3_len <= 0x1FF and 0 <= m.l4_len <= 0xFF
        assert 0 <= m.outer_l2_len <= 0xFFFF and 0 <= m.outer_l3_len <= 0xFFFF
        assert m != case.pkts[0].meta
        assert o.pkts[0].data == case.pkts[0].data       # the bytes are untouched


def test_length_tweak_makes_check_tx_complain():
    case = seed_case("ipv4-tcp-cksum")
    seen = 0
    for o in runs(LengthTweak(), case, 30):
        field = last_step(o)["what"].split()[0]
        if field in ("l2_len", "l3_len", "l4_len"):
            seen += 1
            codes = {v.code for v in check_tx(o.pkts[0], o.cfg)}
            assert codes & {"l2_len_mismatch", "l3_len_mismatch", "l4_len_mismatch"}
    assert seen >= 15


def test_tso_segsz():
    case = seed_case("ipv4-tcp-tso")
    outs = runs(TsoSegsz(), case)
    for o in outs:
        assert 0 <= o.pkts[0].meta.tso_segsz <= 0xFFFF
        assert o.pkts[0].meta.tso_segsz != case.pkts[0].meta.tso_segsz
    assert {o.pkts[0].meta.tso_segsz for o in outs} & {0, 1, 0x3FFF, 0x4000}


def test_force_fields_ranges():
    case = seed_case("ipv4-tcp")
    notes = []
    seen_large = False
    for o in runs(ForceFields(), case, 800):
        for name, value in o.pkts[0].meta.overrides.items():
            if name == "pkt_len":
                assert 0 <= value <= 0xFFFFFFFF
                seen_large |= value > 0xFFFF
            else:
                assert 0 <= value <= 0xFFFF
        notes += [s["what"] for s in o.provenance.get("steps", ())]
    assert not any("clamped" in n for n in notes)
    assert seen_large, "pkt_len above 65535 is expressible on the wire"


def test_force_fields_lies_about_the_chain():
    case = seed_case("ipv4-tcp", shape="split")
    outs = runs(ForceFields(), case, 200)
    lies = [o for o in outs if o.pkts[0].meta.nb_segs is not None
            and o.pkts[0].meta.nb_segs != o.pkts[0].n_segs]
    assert len(lies) >= 20
    values = {o.pkts[0].meta.nb_segs for o in outs if o.pkts[0].meta.nb_segs is not None}
    assert values & set(HINIC3.nb_segs)
    for o in outs:
        assert o.pkts[0].n_segs == 2                     # the chain itself is untouched


def test_dynfield_write():
    case = seed_case("ipv4-tcp")
    outs = runs(DynFieldWrite(), case)
    for o in outs:
        dyn = o.pkts[0].meta.dynfields
        assert 1 <= len(dyn) <= P.MAX_DYN
        assert all(0 <= d.off <= 0xFFFF and d.size in (1, 2, 4, 8) for d in dyn)
    assert any(d.off >= HINIC3.mbuf_size for o in outs for d in o.pkts[0].meta.dynfields)


def test_offload_strip_and_swap():
    case = seed_case("ipv4-tcp-cksum")
    assert OffloadStrip().mutate(case, ctx(1)).pkts[0].meta.ol_flags == 0
    plain = seed_case("ipv4-tcp")
    assert OffloadStrip().mutate(plain, ctx(1)) is plain

    def l4(o):
        return o.pkts[0].meta.ol_flags & ABI.mbuf_tx["TX_L4_MASK"]

    outs = runs(OffloadSwapL4(), case)
    assert any(l4(o) != l4(case) for o in outs)
    allowed = (0, ABI.mbuf_tx["TX_TCP_CKSUM"], ABI.mbuf_tx["TX_UDP_CKSUM"],
               ABI.mbuf_tx["TX_SCTP_CKSUM"])
    assert all(l4(o) in allowed for o in outs)


def test_hash_packet_type_and_vlan_tci():
    case = seed_case("ipv4-tcp")
    for m in (HashFields(), PacketType(), VlanTci()):
        outs = runs(m, case)
        assert all(o.pkts[0].meta != case.pkts[0].meta for o in outs)
        assert all(last_step(o)["mutator"] == m.name for o in outs)


# ---- topology ---------------------------------------------------------------------

def test_resplit():
    case = seed_case("ipv4-tcp")
    outs = changed_only(runs(Resplit(), case), case)
    assert len(outs) >= 55
    for o in outs:
        pkt = o.pkts[0]
        assert pkt.data == case.pkts[0].data
        assert 1 <= pkt.n_segs <= P.MAX_SEGS
        assert pkt.n_segs != case.pkts[0].n_segs
    assert {o.pkts[0].n_segs for o in outs} & {27, 28, 29, 37, 38, 39}


def test_nb_segs_lie():
    case = seed_case("ipv4-tcp", shape="split")
    outs = runs(NbSegsLie(), case)
    for o in outs:
        assert o.pkts[0].meta.nb_segs is not None
        assert o.pkts[0].n_segs == 2
    assert {o.pkts[0].meta.nb_segs for o in outs} & {38, 255, 256}


def test_zero_len_seg():
    case = seed_case("ipv4-tcp", shape="split")
    outs = runs(ZeroLenSeg(), case)
    for o in outs:
        assert any(s.kind == P.SegKind.EMPTY for s in o.pkts[0].segs)
    assert any(o.pkts[0].data == case.pkts[0].data for o in outs)     # inserted
    assert any(o.pkts[0].data != case.pkts[0].data for o in outs)     # a segment emptied
    # a single-segment packet can only get an inserted empty segment
    single = seed_case("ipv4-tcp")
    for o in runs(ZeroLenSeg(), single):
        assert o.pkts[0].data == single.pkts[0].data
        assert o.pkts[0].segs[0].payload == single.pkts[0].data or \
            o.pkts[0].segs[0].kind == P.SegKind.EMPTY


def test_headroom_buf_len_and_seg_data_len():
    case = seed_case("ipv4-tcp", shape="split")
    for m in (Headroom(), BufLen(), SegDataLen()):
        assert all(o is not case for o in runs(m, case))
    head = runs(Headroom(), case)
    assert any(o.pkts[0].meta.data_off is not None
               or any(s.data_off is not None for s in o.pkts[0].segs) for o in head)
    buf = runs(BufLen(), case)
    assert any(o.pkts[0].meta.buf_len is not None
               or any(s.buf_len is not None for s in o.pkts[0].segs) for o in buf)
    assert all(any(s.data_len is not None for s in o.pkts[0].segs)
               for o in runs(SegDataLen(), case))


def test_first_seg_short():
    case = seed_case("ipv4-tcp")
    outs = runs(FirstSegShort(), case)
    for o in outs:
        pkt = o.pkts[0]
        assert len(pkt.segs[0].payload) <= header_len(pkt)
        assert pkt.data == case.pkts[0].data
    assert any(len(o.pkts[0].segs[0].payload) < header_len(o.pkts[0]) for o in outs)


def test_topology():
    case = seed_case("ipv4-tcp")
    outs = runs(Topology(), case)
    assert {o.pkts[0].topology for o in outs} == {int(t) for t in P.Topology}
    for o in outs:
        pkt = o.pkts[0]
        assert (pkt.clone_count > 0) == (pkt.topology == P.Topology.CLONE)


def test_seg_shuffle_and_merge():
    many = seed_case("ipv4-tcp", shape="many")
    for o in runs(SegShuffle(), many):
        assert o.pkts[0].segs[0] == many.pkts[0].segs[0]
        assert sorted(s.payload for s in o.pkts[0].segs) == \
            sorted(s.payload for s in many.pkts[0].segs)
    single = seed_case("ipv4-tcp")
    assert SegShuffle().mutate(single, ctx(1)) is single
    merged = MergeSegs().mutate(many, ctx(1))
    assert merged.pkts[0].n_segs == 1 and merged.pkts[0].data == many.pkts[0].data
    assert MergeSegs().mutate(single, ctx(1)) is single


def test_burst():
    case = seed_case("ipv4-tcp")
    outs = runs(Burst(), case)
    assert any(o.pkts[0].repeat != 1 for o in outs)
    assert any(o.tx.cycles != 1 for o in outs)


# ---- bytes --------------------------------------------------------------------------

def test_bit_flip_flips_single_bits():
    case = seed_case("ipv4-tcp")
    for o in changed_only(runs(BitFlip(), case), case):
        a, b = case.pkts[0].data, o.pkts[0].data
        assert len(a) == len(b)
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        assert 1 <= len(diff) <= 3
        # one bit per flip; a byte picked twice may differ in two bits
        bits = sum(bin(a[i] ^ b[i]).count("1") for i in diff)
        assert 1 <= bits <= 3


def test_byte_set_uses_boundary_values():
    case = seed_case("ipv4-tcp")
    for o in changed_only(runs(ByteSet(), case), case):
        a, b = case.pkts[0].data, o.pkts[0].data
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        assert 1 <= len(diff) <= 4
        assert all(b[i] in (0x00, 0xFF, 0x80, 0x7F, 0x01) for i in diff)


def test_field_mutate_changes_one_header_field():
    case = seed_case("ipv4-tcp")
    fields = {f[0]: f for f in field_table(case.pkts[0])}
    for o in runs(FieldMutate(), case):
        pkt = o.pkts[0]
        name = last_step(o)["what"].split(" = ")[0]
        assert name in fields
        _, off, width, _ = fields[name]
        assert len(pkt.data) == len(case.pkts[0].data)
        assert pkt.data[:off] == case.pkts[0].data[:off]
        assert pkt.data[off + width:] == case.pkts[0].data[off + width:]


def test_field_table_covers_tunnel_layers():
    pkt = T.build_pkt("vxlan-ipv4-tcp", random.Random(1), caps=CAPS, profile=HINIC3)
    names = {f[0] for f in field_table(pkt)}
    assert {"eth.type", "ip.ttl", "udp.dport", "vxlan.ip.proto", "vxlan.tcp.flags"} <= names


def test_truncate():
    case = seed_case("ipv4-tcp")
    for o in runs(Truncate(), case):
        pkt = o.pkts[0]
        assert 0 < pkt.pkt_len < case.pkts[0].pkt_len
        assert pkt.data == case.pkts[0].data[:pkt.pkt_len]
        assert pkt.pkt_len - pkt.tag_off >= TAG_LEN
        assert pkt.data[:pkt.tag_off] == case.pkts[0].data[:pkt.tag_off]


def test_extend():
    case = seed_case("ipv4-tcp")
    for o in runs(Extend(), case):
        pkt = o.pkts[0]
        assert pkt.pkt_len > case.pkts[0].pkt_len
        assert pkt.data[:case.pkts[0].pkt_len] == case.pkts[0].data
        assert pkt.tag_off == case.pkts[0].tag_off


def test_checksum_break():
    case = seed_case("ipv4-tcp")
    names = set()
    for o in runs(ChecksumBreak(), case):
        names.add(last_step(o)["what"].split(" = ")[0])
        assert pk.verify_frame(o.pkts[0].data) != []
    assert names & {"IPv4 header checksum", "TCP checksum"}


def test_payload_pattern():
    case = seed_case("ipv4-tcp")
    for o in runs(PayloadPattern(), case):
        pkt = o.pkts[0]
        kind = last_step(o)["what"].split()[-1]
        start, end = header_len(pkt), pkt.pkt_len
        # the tag bytes keep their original value
        region = pkt.data[start:pkt.tag_off] + pkt.data[pkt.tag_off + TAG_LEN:end]
        if kind == "zero":
            assert set(region) <= {0}
        elif kind == "ff":
            assert set(region) <= {0xFF}
        elif kind == "count":
            assert region == bytes((start + k) & 0xFF for k in range(end - start)
                                   if not (pkt.tag_off <= start + k < pkt.tag_off + TAG_LEN))
        assert pkt.data[pkt.tag_off:pkt.tag_off + TAG_LEN] == \
            case.pkts[0].data[case.pkts[0].tag_off:case.pkts[0].tag_off + TAG_LEN]


def test_chunk_dup():
    case = seed_case("ipv4-tcp")
    for o in changed_only(runs(ChunkDup(), case), case):
        pkt = o.pkts[0]
        size = int(last_step(o)["what"].split()[0])
        assert pkt.pkt_len == case.pkts[0].pkt_len + size
        assert pkt.data[:header_len(pkt)] == case.pkts[0].data[:header_len(pkt)]


# ---- configuration ---------------------------------------------------------------------

def test_offload_toggle():
    case = seed_case("ipv4-tcp-cksum")
    outs = runs(OffloadToggle(), case)
    assert all(o.cfg != case.cfg for o in outs)
    assert all((o.cfg.rx_offloads & ~CAPS.rx_offload_capa) == 0 for o in outs)
    # now and then it asks for an offload the PMD does not have
    assert any(o.cfg.tx_offloads & ~CAPS.tx_offload_capa for o in runs(OffloadToggle(), case, 200))


def test_mtu_queue_depth_and_threshold():
    case = seed_case("ipv4-tcp")
    assert {o.cfg.mtu for o in runs(Mtu(), case)} & set(HINIC3.mtu)
    depths = {o.cfg.nb_rx_desc for o in runs(QueueDepth(), case)}
    depths |= {o.cfg.nb_tx_desc for o in runs(QueueDepth(), case)}
    assert {128, 16384} & depths
    outs = runs(Threshold(), case, 200)
    for o in outs:
        for field in ("rx_free_thresh", "tx_free_thresh", "tx_rs_thresh"):
            assert 0 <= getattr(o.cfg, field) <= 0xFFFF
    assert any(o.cfg.rx_free_thresh in (case.cfg.nb_rx_desc - 1, case.cfg.nb_rx_desc)
               for o in outs)


def test_other_config_mutators():
    case = seed_case("ipv4-tcp")
    for o in runs(QueueCount(), case):
        assert 0 <= o.cfg.nb_rx_q <= 0xFFFF and 0 <= o.cfg.nb_tx_q <= 0xFFFF
    for o in runs(RxOffloadSet(), case):
        assert (o.cfg.rx_offloads & ~CAPS.rx_offload_capa) == 0
    for o in runs(RssHf(), case):
        assert 0 <= o.cfg.rss_hf <= 0xFFFFFFFF
    for o in runs(LroSize(), case):
        assert 0 <= o.cfg.max_lro_pkt_size <= 0xFFFFFFFF
    assert {o.cfg.lpbk_mode for o in runs(Lpbk(), case)} <= {0, 1, 2, 3, 255}
    vlan = runs(VlanConf(), case)
    assert any(o.cfg.pvid != case.cfg.pvid for o in vlan)
    assert any(o.cfg.inner_vlan_tpid != 0 for o in vlan)
    for o in runs(Reconfig(), case):
        assert o.cfg.flags & (P.CFG_F_FORCE | P.CFG_F_NEW_POOL)


# ---- operations ----------------------------------------------------------------------------

def test_control_plane_ops_and_their_arguments():
    case = seed_case("ipv4-tcp")
    for m in (DevCycle(), MtuSet(), MacOps(), VlanFilter(), VlanOffload(), VlanTpid(),
              RssReta(), RssHash(), UdpTunnelPort(), QueryOps(), PfcEeprom()):
        for o in runs(m, case, 40):
            assert 1 <= len(o.ops) <= (3 if m.name == "dev_cycle" else 1)
            for op in o.ops:
                P.Opcode(op.opcode)           # a known opcode
    for o in runs(MtuSet(), case):
        assert len(o.ops[0].args) == 4
    for o in runs(MacOps(), case):
        assert len(o.ops[0].args) in (6, 10)
    for o in runs(VlanFilter(), case):
        assert len(o.ops[0].args) == 3
    for o in runs(VlanOffload(), case):
        assert len(o.ops[0].args) == 2
    for o in runs(VlanTpid(), case):
        assert len(o.ops[0].args) == 3
    for o in runs(RssReta(), case):
        size = struct.unpack_from("<H", o.ops[0].args, 0)[0]
        assert len(o.ops[0].args) == 2 + 2 * size and size <= 512
    for o in runs(RssHash(), case):
        assert len(o.ops[0].args) == 8
    for o in runs(UdpTunnelPort(), case):
        assert len(o.ops[0].args) == 3
    for o in runs(PfcEeprom(), case):
        code = P.Opcode(o.ops[0].opcode)
        if code == P.Opcode.PRIORITY_FLOW_CTRL_SET:
            assert len(o.ops[0].args) == 10
        elif code == P.Opcode.EEPROM_READ:
            assert len(o.ops[0].args) == 8
        else:
            assert len(o.ops[0].args) >= 4
    dev = {P.Opcode(op.opcode) for o in runs(DevCycle(), case) for op in o.ops}
    assert dev <= {P.Opcode.DEV_START, P.Opcode.DEV_STOP, P.Opcode.DEV_RESET,
                   P.Opcode.HARDWARE_RESET}


def test_mbuf_ops_and_their_arguments():
    case = seed_case("ipv4-tcp")
    one_arg = {P.Opcode.MBUF_FREE, P.Opcode.MBUF_FREE_SEG, P.Opcode.MBUF_COPY,
               P.Opcode.MBUF_LINEARIZE, P.Opcode.MBUF_CONTIGUOUS, P.Opcode.MBUF_SANITY,
               P.Opcode.MBUF_DUMP}
    ten = {P.Opcode.MBUF_PREPEND, P.Opcode.MBUF_APPEND, P.Opcode.MBUF_ADJ,
           P.Opcode.MBUF_TRIM, P.Opcode.MBUF_REALLOC}
    for o in runs(MbufOps(), case, 120):
        assert o.ops
        for op in o.ops:
            code = P.Opcode(op.opcode)
            assert code >= P.Opcode.MBUF_ALLOC
            if code == P.Opcode.MBUF_ALLOC:
                assert len(op.args) == 4
            elif code == P.Opcode.MBUF_CLONE or code == P.Opcode.MBUF_ATTACH_EXTBUF:
                assert len(op.args) == 12
            elif code in (P.Opcode.MBUF_ATTACH, P.Opcode.MBUF_READ, P.Opcode.MBUF_CHAIN):
                assert len(op.args) == 16
            elif code in ten:
                assert len(op.args) == 10
            elif code == P.Opcode.MBUF_DYNFIELD_REGISTER:
                assert len(op.args) >= 8
            elif code == P.Opcode.MBUF_DYNFIELD_GET:
                assert len(op.args) == 11      # u64 handle; u16 off; u8 size
            elif code == P.Opcode.MBUF_DYNFIELD_SET:
                assert len(op.args) == 19      # u64 handle; u16 off; u8 size; u64 value
            else:
                assert code in one_arg and len(op.args) == 8


def test_op_list_mutators():
    base = seed_case("ipv4-tcp").with_(
        ops=tuple(make_op("MTU_SET", 1500 + i) for i in range(4)))
    shuffled = OpShuffle().mutate(base, ctx(1))
    assert sorted(op.args for op in shuffled.ops) == sorted(op.args for op in base.ops)
    assert len(OpDrop().mutate(base, ctx(1)).ops) == 3
    assert len(OpDup().mutate(base, ctx(1)).ops) == 5
    assert OpClear().mutate(base, ctx(1)).ops == ()
    empty = seed_case("ipv4-tcp")
    for m in (OpShuffle(), OpDrop(), OpDup(), OpClear()):
        assert m.mutate(empty, ctx(1)) is empty


def test_op_count_is_capped():
    big = seed_case("ipv4-tcp").with_(
        ops=tuple(make_op("MTU_SET", 1500 + i) for i in range(250)))
    for m in (DevCycle(), MbufOps(), RssReta(), PfcEeprom(), MacOps()):
        assert len(m.mutate(big, ctx(1)).ops) <= P.MAX_OPS


def test_flow_ops():
    case = seed_case("ipv4-tcp")
    out = FlowOps().mutate(case, ctx(1))
    if out is case:
        return          # pmdfuzz.flow is not installed
    codes = [P.Opcode(op.opcode) for op in out.ops]
    assert P.Opcode.FLOW_VALIDATE in codes and P.Opcode.FLOW_CREATE in codes
