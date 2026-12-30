"""Mutator plumbing: context, base class and the helpers every mutator uses.

A mutator takes a :class:`Case` and returns a new one. It never changes the
case it was given: cases, packets and segments are immutable, and provenance
dictionaries are copied before they are extended.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from .. import proto as P
from ..abi import Abi
from ..model import Case, Pkt, PortCaps, Seg

TAG_LEN = P.TAG_LEN
MAX_SEGS = P.MAX_SEGS
MAX_DYN = P.MAX_DYN


@dataclass
class MutContext:
    """What a mutator may look at besides the case itself."""

    rng: random.Random
    caps: PortCaps | None = None
    abi: Abi = field(default_factory=Abi)
    profile: object = None
    #: keep the Ethernet addresses intact (a switch decides where a frame
    #: goes by its destination address)
    protect_l2: bool = False
    #: layout of the completion entries of a mock port ("separate",
    #: "sep_compact", "compact"); None when the case has no hardware
    #: descriptors or the layout is unknown
    form: str | None = None

    def __post_init__(self):
        if self.caps is not None:
            self.abi = self.caps.abi
        if self.profile is None:
            from .profiles import get_profile
            self.profile = get_profile(self.caps)


class Mutator:
    """Base class. Subclasses implement :meth:`mutate`."""

    name = "base"
    weight = 1.0
    #: what a case must carry for this mutator to be worth picking: "any",
    #: "packets" (a packet to change) or "hw" (hardware descriptors). None
    #: leaves the decision to the engine, which treats the mutators of
    #: meta / topo / bytes as packet mutators and the others as "any".
    needs: str | None = None

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        raise NotImplementedError

    def done(self, case: Case, what: str) -> Case:
        """Record in the provenance what this mutator just did."""
        prov = dict(case.provenance)
        steps = list(prov.get("steps", ()))
        steps.append({"mutator": self.name, "what": what})
        prov["steps"] = steps
        return case.with_(provenance=prov)


# ---- case surgery -----------------------------------------------------------

def with_pkt(case: Case, index: int, pkt: Pkt) -> Case:
    pkts = list(case.pkts)
    pkts[index] = pkt
    return case.with_(pkts=tuple(pkts))


def with_meta(case: Case, index: int, **kw) -> Case:
    return with_pkt(case, index, case.pkts[index].with_(meta=case.pkts[index].meta.with_(**kw)))


def with_cfg(case: Case, **kw) -> Case:
    return case.with_(cfg=case.cfg.with_(**kw))


def pick_pkt(case: Case, rng: random.Random):
    """A random packet of the case as (index, packet)."""
    if not case.pkts:
        raise IndexError("the case has no packets")
    index = rng.randrange(len(case.pkts))
    return index, case.pkts[index]


def each_pkt(case: Case, ctx: MutContext, fn, probability: float = 1.0) -> Case:
    """Apply ``fn(pkt, ctx) -> Pkt`` to the packets of a case. With
    ``probability`` below 1 each packet is touched with that probability,
    and at least one always is."""
    if not case.pkts:
        return case
    touched = False
    out = list(case.pkts)
    for i, pkt in enumerate(case.pkts):
        if touched and ctx.rng.random() > probability:
            continue
        out[i] = fn(pkt, ctx)
        touched = True
    return case.with_(pkts=tuple(out))


# ---- byte positions ------------------------------------------------------------

def concat(pkt: Pkt) -> bytes:
    """The packet bytes as one string (what the wire would carry)."""
    return pkt.data


def seg_starts(pkt: Pkt) -> list:
    """Absolute offset of the first byte of every segment."""
    starts, pos = [], 0
    for seg in pkt.segs:
        starts.append(pos)
        pos += len(seg.payload)
    return starts


def tag_range(pkt: Pkt):
    """The byte range the worker overwrites with the tag, or None."""
    if pkt.tag_off is None:
        return None
    return pkt.tag_off, pkt.tag_off + TAG_LEN


def is_protected(pkt: Pkt, pos: int, ctx: MutContext) -> bool:
    """True for a byte a byte-level mutator must not touch."""
    rng = tag_range(pkt)
    if rng is not None and rng[0] <= pos < rng[1]:
        return True
    if ctx.protect_l2 and pos < 12:
        return True
    return False


def write_bytes(pkt: Pkt, pos: int, data: bytes, ctx: MutContext):
    """A copy of ``pkt`` with ``data`` written at absolute offset ``pos``,
    crossing segment boundaries as needed. Returns None when any byte of the
    range is protected or outside the packet."""
    if not data:
        return pkt
    total = len(pkt.data)
    if pos < 0 or pos + len(data) > total:
        return None
    for i in range(len(data)):
        if is_protected(pkt, pos + i, ctx):
            return None
    segs = list(pkt.segs)
    starts = seg_starts(pkt)
    si = 0
    while si < len(segs) and not (starts[si] <= pos < starts[si] + len(segs[si].payload)):
        si += 1
    if si >= len(segs):
        return None
    off = pos - starts[si]
    chunk = data
    while chunk:
        if si >= len(segs):
            return None
        seg = segs[si]
        n = min(len(chunk), len(seg.payload) - off)
        if n > 0:
            segs[si] = seg.with_(payload=seg.payload[:off] + chunk[:n] + seg.payload[off + n:])
            chunk = chunk[n:]
        si += 1
        off = 0
    return pkt.with_(segs=tuple(segs))


def splice(pkt: Pkt, pos: int, remove: int, insert: bytes, ctx: MutContext):
    """A copy of ``pkt`` with ``remove`` bytes at absolute offset ``pos``
    replaced by ``insert``, which may be longer or shorter.

    Segment boundaries follow the change: the segment that contains ``pos``
    grows or shrinks, a segment whose bytes are all removed stays in the
    chain as an empty one. Returns None when a removed byte is protected,
    when the position is outside the packet, or when the splice would touch
    the Ethernet addresses while ``ctx.protect_l2`` is set.
    """
    data = pkt.data
    if pos < 0 or remove < 0 or pos + remove > len(data):
        return None
    tag = tag_range(pkt)
    if tag is not None and remove and not (pos + remove <= tag[0] or pos >= tag[1]):
        return None
    if ctx.protect_l2 and pos < 12 and (remove or insert):
        return None
    new_data = data[:pos] + insert + data[pos + remove:]
    delta = len(insert) - remove
    new_bounds = []
    for b in seg_starts(pkt):
        if b <= pos:
            new_bounds.append(b)
        elif b >= pos + remove:
            new_bounds.append(b + delta)
        else:
            new_bounds.append(pos + len(insert))
    new_bounds.append(len(new_data))        # the end moves with the data
    segs = []
    for i, seg in enumerate(pkt.segs):
        lo, hi = new_bounds[i], new_bounds[i + 1]
        chunk = new_data[lo:hi]
        segs.append(Seg(chunk, P.SegKind.DATA) if chunk else empty_seg())
    return pkt.with_(segs=tuple(segs))


def resegment(pkt: Pkt, data: bytes, header_len: int, count: int) -> Pkt:
    """Lay ``data`` out in ``count`` segments, the first holding the headers."""
    from ..gen.templates import split_segments
    return pkt.with_(segs=split_segments(data, header_len, count))


def header_len(pkt: Pkt) -> int:
    """Where the payload starts: Truth when known, else the declared lens."""
    if pkt.truth is not None:
        return min(pkt.truth.payload_off, pkt.pkt_len)
    return min(pkt.meta.header_len, pkt.pkt_len)


# ---- small value helpers ---------------------------------------------------------

def u16(value: int) -> int:
    return value & 0xFFFF


def pick(ctx: MutContext, values, default=None):
    """A random element of ``values`` (or ``default`` when it is empty)."""
    values = list(values) if values else []
    return ctx.rng.choice(values) if values else default


def boundary(ctx: MutContext, values, current: int, span: int = 512) -> int:
    """A boundary value from a profile list, a small delta from ``current``,
    or a random value below ``span``."""
    r = ctx.rng.random()
    if r < 0.5:
        v = pick(ctx, values)
        if v is not None:
            return v
    if r < 0.8:
        return max(0, current + ctx.rng.choice((-8, -2, -1, 1, 2, 8, 20, 40)))
    return ctx.rng.randrange(0, span)


def empty_seg() -> Seg:
    return Seg(b"", P.SegKind.EMPTY)
