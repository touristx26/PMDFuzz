"""Case <-> wire encoding.

The wire form carries numeric flags and raw bytes; names live only in the
JSON/YAML form (see pmdfuzz.model.serialize). ``decode_case`` is used by the
console's tools and by the fake agent in the tests.
"""

from __future__ import annotations

from dataclasses import replace

from . import proto as P
from .model.case import Case, PortCfg, TxSpec
from .model.ops import Op
from .model.pkt import DynField, HwDesc, MbufMeta, Pkt, Seg

_M64 = (1 << 64) - 1
_M32 = (1 << 32) - 1
_M16 = 0xFFFF

_OVERRIDE_BITS = (
    ("pkt_len", P.M_PKT_LEN), ("data_len", P.M_DATA_LEN), ("nb_segs", P.M_NB_SEGS),
    ("refcnt", P.M_REFCNT), ("port", P.M_PORT), ("priv_size", P.M_PRIV_SIZE),
    ("data_off", P.M_DATA_OFF), ("buf_len", P.M_BUF_LEN),
)
_OVERRIDE_BY_BIT = {bit: name for name, bit in _OVERRIDE_BITS}

_CFG_FIELDS = (
    "flags", "mtu", "rx_offloads", "tx_offloads", "nb_rx_q", "nb_tx_q",
    "nb_rx_desc", "nb_tx_desc", "rx_free_thresh", "tx_free_thresh",
    "tx_rs_thresh", "lpbk_mode", "adv_flags", "pvid", "inner_vlan_tpid",
    "rx_drop_en", "rss_hf", "max_lro_pkt_size",
)


def cfg_to_wire(cfg: PortCfg) -> P.PortCfgWire:
    v = {name: getattr(cfg, name) for name in _CFG_FIELDS}
    return P.PortCfgWire(
        v["flags"] & _M32, v["mtu"] & _M32, v["rx_offloads"] & _M64,
        v["tx_offloads"] & _M64, v["nb_rx_q"] & _M16, v["nb_tx_q"] & _M16,
        v["nb_rx_desc"] & _M16, v["nb_tx_desc"] & _M16,
        v["rx_free_thresh"] & _M16, v["tx_free_thresh"] & _M16,
        v["tx_rs_thresh"] & _M16, 0, v["lpbk_mode"] & _M16, v["adv_flags"] & _M16,
        v["pvid"] & _M16, v["inner_vlan_tpid"] & _M16, v["rx_drop_en"] & _M16, 0,
        v["rss_hf"] & _M32, v["max_lro_pkt_size"] & _M32, 0)


def cfg_from_wire(w: P.PortCfgWire) -> PortCfg:
    return PortCfg(**{name: getattr(w, name) for name in _CFG_FIELDS})


def meta_to_wire(meta: MbufMeta) -> P.MbufMetaWire:
    mask = 0
    forced = {}
    for name, bit in _OVERRIDE_BITS:
        value = getattr(meta, name)
        if value is not None:
            mask |= bit
            forced[name] = value & (_M32 if name == "pkt_len" else _M16)
        else:
            forced[name] = 0
    return P.MbufMetaWire(
        mask, meta.ol_flags & _M64, meta.timestamp & _M64, meta.userdata & _M64,
        meta.userdata2 & _M64, meta.packet_type & _M32, meta.rss & _M32,
        meta.fdir_lo & _M32, meta.fdir_hi & _M32,
        meta.l2_len & _M16, meta.l3_len & _M16, meta.l4_len & _M16,
        meta.tso_segsz & _M16, meta.outer_l2_len & _M16, meta.outer_l3_len & _M16,
        meta.vlan_tci & _M16, meta.vlan_tci_outer & _M16,
        forced["pkt_len"], forced["data_len"], forced["nb_segs"], forced["refcnt"],
        forced["port"], forced["priv_size"], forced["data_off"], forced["buf_len"],
        0, 0, 0, 0)


def meta_from_wire(w: P.MbufMetaWire) -> MbufMeta:
    forced = {name: (getattr(w, name) if w.set_mask & bit else None)
              for name, bit in _OVERRIDE_BITS}
    return MbufMeta(
        ol_flags=w.ol_flags, l2_len=w.l2_len, l3_len=w.l3_len, l4_len=w.l4_len,
        tso_segsz=w.tso_segsz, outer_l2_len=w.outer_l2_len,
        outer_l3_len=w.outer_l3_len, vlan_tci=w.vlan_tci,
        vlan_tci_outer=w.vlan_tci_outer, packet_type=w.packet_type, rss=w.rss,
        fdir_lo=w.fdir_lo, fdir_hi=w.fdir_hi, timestamp=w.timestamp,
        userdata=w.userdata, userdata2=w.userdata2, **forced)


def encode_pkt(pkt: Pkt) -> bytes:
    if len(pkt.segs) > P.MAX_SEGS:
        raise P.ProtoError(f"too many segments: {len(pkt.segs)}")
    if len(pkt.meta.dynfields) > P.MAX_DYN:
        raise P.ProtoError(f"too many dynfields: {len(pkt.meta.dynfields)}")
    hdr = P.PktHdrWire(
        meta_to_wire(pkt.meta),
        P.NO_TAG_OFF if pkt.tag_off is None else pkt.tag_off & _M16,
        pkt.repeat & _M16, pkt.topology & 0xFF, len(pkt.segs),
        len(pkt.meta.dynfields), pkt.flags & 0xFF, pkt.clone_count & _M32,
        (0, 0, 0, 0, 0))
    out = [P.encode_pkt_hdr(hdr)]
    for d in pkt.meta.dynfields:
        out.append(P.encode_dynfield(d.off & _M16, d.size & 0xFF, d.value & _M64))
    for seg in pkt.segs:
        payload = seg.payload if seg.kind == P.SegKind.DATA else b""
        out.append(P.encode_seg_hdr(P.SegHdrWire(
            len(payload),
            P.NO_TAG_OFF if seg.data_off is None else seg.data_off & _M16,
            0 if seg.buf_len is None else seg.buf_len & _M16,
            P.NO_DATA_LEN if seg.data_len is None else seg.data_len & _M16,
            seg.kind & 0xFF, 0)))
        out.append(payload)
    return b"".join(out)


def decode_pkt(r: P.Reader) -> Pkt:
    hdr = P.decode_pkt_hdr(r.take(P.S_PKT_HDR.size))
    if hdr.n_segs > P.MAX_SEGS or hdr.n_dyn > P.MAX_DYN:
        raise P.ProtoError("packet exceeds segment or dynfield limit")
    meta = meta_from_wire(hdr.meta)
    dyn = []
    for _ in range(hdr.n_dyn):
        d = P.decode_dynfield(r.take(P.S_DYNFIELD.size))
        dyn.append(DynField(d.off, d.size, d.value))
    segs = []
    for _ in range(hdr.n_segs):
        s = P.decode_seg_hdr(r.take(P.S_SEG_HDR.size))
        payload = r.take(s.len)
        segs.append(Seg(
            payload=payload, kind=s.kind,
            data_off=None if s.data_off == P.NO_TAG_OFF else s.data_off,
            buf_len=None if s.buf_len == 0 else s.buf_len,
            data_len=None if s.data_len == P.NO_DATA_LEN else s.data_len))
    return Pkt(
        segs=tuple(segs), meta=replace(meta, dynfields=tuple(dyn)),
        topology=hdr.topology, repeat=hdr.repeat,
        tag_off=None if hdr.tag_off == P.NO_TAG_OFF else hdr.tag_off,
        clone_count=hdr.clone_count, flags=hdr.flags)


def encode_case(case: Case) -> bytes:
    if len(case.pkts) > P.MAX_PKTS or len(case.ops) > P.MAX_OPS:
        raise P.ProtoError("case exceeds packet or op limit")
    tx = case.tx
    hdr = P.CaseHdrWire(
        case.case_id & _M64, (case.tag_lo or 0) & _M64, (case.tag_hi or 0) & _M64,
        case.flags & _M32, case.timeout_us & _M32, case.expect_pkts & _M32,
        case.role & _M16, len(case.ops), len(case.pkts), tx.flags & _M16,
        P.S_TX_SPEC.pack(tx.queue & _M16, tx.cycles & _M16, tx.gap_us & _M32,
                         tx.drain_us & _M32, 0),
        len(case.hw) & _M16, case.hw_flags & _M16,
        P.encode_port_cfg(cfg_to_wire(case.cfg)))
    out = [P.S_CASE_HDR.pack(*hdr)]
    for op in case.ops:
        out.append(P.encode_op(op.opcode, op.args, op.flags))
    for pkt in case.pkts:
        out.append(encode_pkt(pkt))
    for hw in case.hw:
        out.append(P.encode_hw_desc(hw.kind, hw.data, hw.flags))
    return b"".join(out)


def decode_case(r: P.Reader) -> Case:
    hdr = P.CaseHdrWire._make(r.unpack(P.S_CASE_HDR))
    if hdr.n_ops > P.MAX_OPS or hdr.n_pkts > P.MAX_PKTS:
        raise P.ProtoError("case exceeds packet or op limit")
    ops = []
    for _ in range(hdr.n_ops):
        opcode, flags, arg_len = r.unpack(P.S_OP_HDR)
        ops.append(Op(opcode, r.take(arg_len), flags))
    pkts = tuple(decode_pkt(r) for _ in range(hdr.n_pkts))
    hw = []
    for _ in range(hdr.n_hw):
        h, data = P.decode_hw_desc(r)
        hw.append(HwDesc(kind=h.kind, data=data, flags=h.flags))
    tx = P.TxSpecWire._make(P.S_TX_SPEC.unpack(hdr.tx))
    return Case(
        case_id=hdr.case_id, cfg=cfg_from_wire(P.decode_port_cfg(hdr.cfg)),
        pkts=pkts, ops=tuple(ops),
        hw=tuple(hw), role=hdr.role,
        tx=TxSpec(queue=tx.queue, cycles=tx.cycles, gap_us=tx.gap_us,
                  drain_us=tx.drain_us, flags=hdr.tx_flags),
        flags=hdr.flags, timeout_us=hdr.timeout_us, expect_pkts=hdr.expect_pkts,
        tag_lo=hdr.tag_lo or None, tag_hi=hdr.tag_hi or None,
        hw_flags=hdr.hw_flags)


def encode_batch(cases: list[Case]) -> bytes:
    if not cases:
        raise P.ProtoError("empty batch")
    return P.encode_batch_hdr(len(cases), cases[0].case_id) + b"".join(
        encode_case(c) for c in cases)


def decode_batch(payload: bytes) -> list[Case]:
    r = P.Reader(payload)
    n_cases, _flags, _first = P.decode_batch_hdr(r.take(P.S_BATCH_HDR.size))
    return [decode_case(r) for _ in range(n_cases)]
