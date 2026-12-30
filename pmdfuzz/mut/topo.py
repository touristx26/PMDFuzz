"""Mutators for the shape of the mbuf chain.

Segment counts around the hinic3 chain walks (28 and 38 ``->next`` steps
without a NULL check), zero-length segments, headroom and buffer lengths that
disagree with the data, and a declared ``nb_segs`` that lies about the chain.
"""

from __future__ import annotations

from .. import proto as P
from ..model import Case, Pkt, Seg
from .base import (MAX_SEGS, MutContext, Mutator, boundary, empty_seg, header_len,
                   pick, pick_pkt, u16, with_meta, with_pkt)


def _resplit(pkt: Pkt, count: int, first_len: int | None = None) -> Pkt:
    """``count`` segments; by default the first one holds the headers."""
    from ..gen.templates import split_segments
    data = pkt.data
    if first_len is None:
        return pkt.with_(segs=split_segments(data, header_len(pkt), count))
    first, rest = data[:first_len], data[first_len:]
    head = Seg(first, P.SegKind.DATA) if first else empty_seg()
    if count <= 2 or not rest:
        tail = (Seg(rest, P.SegKind.DATA) if rest else empty_seg(),)
    else:
        tail = split_segments(rest, 0, count - 1)
    return pkt.with_(segs=(head,) + tail)


class Resplit(Mutator):
    """Lay the packet out in a different number of segments."""

    name = "resplit"
    weight = 2.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        count = pick(ctx, ctx.profile.real_segs, 1)
        if ctx.rng.random() < 0.25:
            count = ctx.rng.randint(1, MAX_SEGS)
        count = max(1, min(int(count), MAX_SEGS))
        new = _resplit(pkt, count)
        if new.segs == pkt.segs:
            return case
        return self.done(with_pkt(case, i, new),
                         f"{pkt.n_segs}->{new.n_segs} segments")


class NbSegsLie(Mutator):
    """Declare an ``nb_segs`` that does not match the chain."""

    name = "nb_segs_lie"
    weight = 2.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        actual = pkt.n_segs
        r = ctx.rng.random()
        if r < 0.5:
            value = pick(ctx, ctx.profile.nb_segs, actual)
        elif r < 0.8:
            value = actual + ctx.rng.choice((-2, -1, 1, 2))
        else:
            value = ctx.rng.randrange(0, 300)
        value = u16(max(0, value))
        return self.done(with_meta(case, i, nb_segs=value),
                         f"nb_segs {actual}->{value} (chain has {actual})")


class ZeroLenSeg(Mutator):
    """Put a zero-length segment in the chain, or empty an existing one."""

    name = "zero_len_seg"
    weight = 1.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        segs = list(pkt.segs)
        if len(segs) >= MAX_SEGS:
            return case
        if ctx.rng.random() < 0.6 or len(segs) == 1:
            pos = ctx.rng.randint(0, len(segs))
            segs.insert(pos, empty_seg())
            what = f"empty segment inserted at {pos}"
        else:
            pos = ctx.rng.randrange(1, len(segs))     # never the first: it holds the headers
            segs[pos] = empty_seg()
            what = f"segment {pos} emptied"
        return self.done(with_pkt(case, i, pkt.with_(segs=tuple(segs))), what)


class Headroom(Mutator):
    """Force ``data_off`` on the head mbuf or on one segment."""

    name = "headroom"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        value = u16(boundary(ctx, ctx.profile.data_off, 128, 4096))
        if ctx.rng.random() < 0.5 or pkt.n_segs == 1:
            new = with_meta(case, i, data_off=value)
            what = f"head data_off {value}"
        else:
            k = ctx.rng.randrange(1, pkt.n_segs)
            segs = list(pkt.segs)
            segs[k] = segs[k].with_(data_off=value)
            new = with_pkt(case, i, pkt.with_(segs=tuple(segs)))
            what = f"segment {k} data_off {value}"
        return self.done(new, what)


class BufLen(Mutator):
    """Force ``buf_len`` on the head mbuf or on one segment."""

    name = "buf_len"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        k = 0 if ctx.rng.random() < 0.5 or pkt.n_segs == 1 else ctx.rng.randrange(pkt.n_segs)
        length = len(pkt.segs[k].payload)
        r = ctx.rng.random()
        if r < 0.5:
            value = pick(ctx, ctx.profile.buf_len, 2048)
        elif r < 0.85:
            value = length + ctx.rng.choice((-1, 0, 1, length))
        else:
            value = ctx.rng.randrange(0, 65536)
        value = u16(max(0, value))
        if k == 0 and ctx.rng.random() < 0.5:
            new = with_meta(case, i, buf_len=value)
            what = f"head buf_len {value}"
        else:
            segs = list(pkt.segs)
            segs[k] = segs[k].with_(buf_len=value)
            new = with_pkt(case, i, pkt.with_(segs=tuple(segs)))
            what = f"segment {k} buf_len {value}"
        return self.done(new, what)


class SegDataLen(Mutator):
    """Force ``data_len`` on one segment (often the first)."""

    name = "seg_data_len"
    weight = 1.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        k = 0 if ctx.rng.random() < 0.6 else ctx.rng.randrange(pkt.n_segs)
        length = len(pkt.segs[k].payload)
        r = ctx.rng.random()
        if r < 0.6:
            value = pick(ctx, ctx.profile.data_len, length)
        elif r < 0.9:
            value = length + ctx.rng.choice((-1, 1, -2, 2))
        else:
            value = ctx.rng.randrange(0, 0x4001)
        value = u16(max(0, value))
        segs = list(pkt.segs)
        segs[k] = segs[k].with_(data_len=value)
        return self.done(with_pkt(case, i, pkt.with_(segs=tuple(segs))),
                         f"segment {k} data_len {length}->{value}")


class FirstSegShort(Mutator):
    """Make the first segment end before the headers do."""

    name = "first_seg_short"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        hdr = header_len(pkt)
        l2 = pkt.meta.l2_len
        first = ctx.rng.choice((1, 2, 8, max(1, l2), l2 + 1, max(1, hdr - 1), hdr))
        first = max(0, min(first, pkt.pkt_len))
        if first >= pkt.pkt_len:
            return case
        new = _resplit(pkt, 2, first_len=first)
        return self.done(with_pkt(case, i, new),
                         f"first segment {first} bytes, headers end at {hdr}")


class Topology(Mutator):
    """Switch between plain, cloned, indirect and external-buffer mbufs."""

    name = "topology"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        topo = ctx.rng.choice((P.Topology.DIRECT, P.Topology.CLONE,
                               P.Topology.CLONE, P.Topology.INDIRECT,
                               P.Topology.EXTBUF))
        clones = ctx.rng.randint(1, 4) if topo == P.Topology.CLONE else 0
        new = pkt.with_(topology=int(topo), clone_count=clones)
        return self.done(with_pkt(case, i, new),
                         f"topology {topo.name.lower()}" + (f" x{clones}" if clones else ""))


class SegShuffle(Mutator):
    """Swap two segments after the first."""

    name = "seg_shuffle"
    weight = 0.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        if pkt.n_segs < 3:
            return case
        a, b = ctx.rng.sample(range(1, pkt.n_segs), 2)
        segs = list(pkt.segs)
        segs[a], segs[b] = segs[b], segs[a]
        return self.done(with_pkt(case, i, pkt.with_(segs=tuple(segs))),
                         f"segments {a} and {b} swapped")


class MergeSegs(Mutator):
    """Put the whole packet in one segment."""

    name = "merge_segs"
    weight = 0.6

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        if pkt.n_segs < 2:
            return case
        new = pkt.with_(segs=(Seg(pkt.data, P.SegKind.DATA),))
        return self.done(with_pkt(case, i, new), f"{pkt.n_segs} segments merged")


class Burst(Mutator):
    """Send the packet several times: per-packet ``repeat`` or case ``cycles``."""

    name = "burst"
    weight = 0.7

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        if ctx.rng.random() < 0.5:
            rep = ctx.rng.choice((1, 2, 4, 8, 32))
            return self.done(with_pkt(case, i, pkt.with_(repeat=rep)), f"repeat {rep}")
        cyc = ctx.rng.choice((1, 2, 3, 8))
        return self.done(case.with_(tx=case.tx.with_(cycles=cyc)), f"cycles {cyc}")


TOPO_MUTATORS = [Resplit(), NbSegsLie(), ZeroLenSeg(), Headroom(), BufLen(),
                 SegDataLen(), FirstSegShort(), Topology(), SegShuffle(),
                 MergeSegs(), Burst()]
