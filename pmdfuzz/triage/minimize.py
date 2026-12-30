"""Delta debugging over a case, keeping whatever made it reproduce."""

from __future__ import annotations

from dataclasses import replace

from .. import proto as P
from ..model import Case, Pkt, Seg
from .replay import reproduces


def _pkts(case: Case, pkts) -> Case:
    return replace(case, pkts=tuple(pkts))


def _drop_ops(case: Case):
    if case.ops:
        yield replace(case, ops=())
    for i in range(len(case.ops) - 1, -1, -1):
        yield replace(case, ops=case.ops[:i] + case.ops[i + 1:])


def _drop_pkts(case: Case):
    if len(case.pkts) > 1:
        yield _pkts(case, ())
    for i in range(len(case.pkts) - 1, -1, -1):
        yield _pkts(case, case.pkts[:i] + case.pkts[i + 1:])


def _merge_segs(case: Case):
    for i, pkt in enumerate(case.pkts):
        if len(pkt.segs) <= 1:
            continue
        pkts = list(case.pkts)
        pkts[i] = replace(pkt, segs=(Seg(pkt.data),))
        yield _pkts(case, pkts)
        body = [s for s in pkt.segs if s.kind != P.SegKind.EMPTY]
        if len(body) != len(pkt.segs):
            pkts[i] = replace(pkt, segs=tuple(body))
            yield _pkts(case, pkts)
        for j in range(len(pkt.segs) - 1):
            merged = Seg(pkt.segs[j].payload + pkt.segs[j + 1].payload)
            segs = pkt.segs[:j] + (merged,) + pkt.segs[j + 2:]
            pkts[i] = replace(pkt, segs=segs)
            yield _pkts(case, pkts)


_OVERRIDE_FIELDS = ("pkt_len", "data_len", "nb_segs", "refcnt", "port", "priv_size",
                    "data_off", "buf_len")


def _clear_overrides(case: Case):
    """One candidate per forced value, each removing only that value."""
    for i, pkt in enumerate(case.pkts):
        for name in _OVERRIDE_FIELDS:
            if getattr(pkt.meta, name) is not None:
                pkts = list(case.pkts)
                pkts[i] = replace(pkt, meta=replace(pkt.meta, **{name: None}))
                yield _pkts(case, pkts)
        if pkt.meta.dynfields:
            pkts = list(case.pkts)
            pkts[i] = replace(pkt, meta=replace(pkt.meta, dynfields=()))
            yield _pkts(case, pkts)
        for j, seg in enumerate(pkt.segs):
            if any(getattr(seg, n) is not None for n in ("data_off", "buf_len", "data_len")):
                pkts = list(case.pkts)
                segs = list(pkt.segs)
                segs[j] = replace(seg, data_off=None, buf_len=None, data_len=None)
                pkts[i] = replace(pkt, segs=tuple(segs))
                yield _pkts(case, pkts)


def _clear_flags(case: Case):
    for i, pkt in enumerate(case.pkts):
        pkts = list(case.pkts)
        meta = pkt.meta
        flags = meta.ol_flags
        if flags:
            pkts[i] = replace(pkt, meta=replace(meta, ol_flags=0))
            yield _pkts(case, pkts)
            for bit in range(64):
                if flags & (1 << bit):
                    pkts[i] = replace(pkt, meta=replace(meta, ol_flags=flags & ~(1 << bit)))
                    yield _pkts(case, pkts)
        for name in ("tso_segsz", "vlan_tci", "vlan_tci_outer", "outer_l2_len",
                     "outer_l3_len", "l2_len", "l3_len", "l4_len"):
            if getattr(meta, name):
                pkts[i] = replace(pkt, meta=replace(meta, **{name: 0}))
                yield _pkts(case, pkts)


def _shrink_payload(case: Case):
    for i, pkt in enumerate(case.pkts):
        pkts = list(case.pkts)
        segs = list(pkt.segs)
        for j in range(len(segs) - 1, -1, -1):
            payload = segs[j].payload
            for size in (len(payload) // 2, 1, 0):
                if size < len(payload):
                    segs[j] = replace(segs[j], payload=payload[:size])
                    pkts[i] = replace(pkt, segs=tuple(segs))
                    yield _pkts(case, pkts)


def _simplify_cfg(case: Case):
    cfg = case.cfg
    for name, value in (("tx_offloads", 0), ("rx_offloads", 0), ("rss_hf", 0),
                        ("max_lro_pkt_size", 0), ("lpbk_mode", 0), ("adv_flags", 0),
                        ("nb_rx_q", 1), ("nb_tx_q", 1), ("nb_rx_desc", 1024),
                        ("nb_tx_desc", 1024), ("rx_free_thresh", 0),
                        ("tx_free_thresh", 0), ("tx_rs_thresh", 0), ("mtu", 1500)):
        if getattr(cfg, name) != value:
            yield replace(case, cfg=replace(cfg, **{name: value}))
    tx = case.tx
    for name, value in (("queue", 0), ("cycles", 1), ("gap_us", 0), ("drain_us", 0),
                        ("flags", 0)):
        if getattr(tx, name) != value:
            yield replace(case, tx=replace(tx, **{name: value}))
    for i, pkt in enumerate(case.pkts):
        if pkt.repeat != 1 or pkt.topology != P.Topology.DIRECT or pkt.clone_count:
            pkts = list(case.pkts)
            pkts[i] = replace(pkt, repeat=1, topology=P.Topology.DIRECT, clone_count=0)
            yield _pkts(case, pkts)
        if pkt.tag_off is not None:
            pkts = list(case.pkts)
            pkts[i] = replace(pkt, tag_off=None)
            yield _pkts(case, pkts)


def _shrink_hw(case: Case):
    if case.hw:
        yield replace(case, hw=())
    for i in range(len(case.hw) - 1, -1, -1):
        yield replace(case, hw=case.hw[:i] + case.hw[i + 1:])
    for i, hw in enumerate(case.hw):
        if len(hw.data) > 1:
            hw_list = list(case.hw)
            hw_list[i] = replace(hw, data=hw.data[:len(hw.data) // 2])
            yield replace(case, hw=tuple(hw_list))


_REDUCERS = (_drop_ops, _drop_pkts, _merge_segs, _clear_overrides, _clear_flags,
             _shrink_payload, _simplify_cfg, _shrink_hw)


def minimize(session, case: Case, n: int = 2, max_steps: int = 200, kinds=None,
             caps: dict | None = None) -> Case:
    """Shrink ``case`` while it still reproduces its problem.

    Tries, in order: dropping ops, packets, segments, forced mbuf values,
    offload flags, payload bytes, port settings and hardware descriptors.
    Every candidate is run ``n`` times in sync mode; a candidate is kept
    only when it reproduces every time. At most ``max_steps`` candidates are
    tried. A case that does not reproduce to begin with is returned as is.
    """
    steps = [0]

    def test(candidate: Case) -> bool:
        steps[0] += 1
        if steps[0] > max_steps:
            return False
        return reproduces(session, candidate, n=n, kinds=kinds, caps=caps)

    if not test(case):
        return case
    current = case
    for reducer in _REDUCERS:
        improved = True
        while improved and steps[0] < max_steps:
            improved = False
            for candidate in reducer(current):
                if test(candidate):
                    current = candidate
                    improved = True
                    break
    return current
