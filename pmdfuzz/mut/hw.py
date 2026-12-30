"""Mutators for the hardware descriptors of an injected receive (mock backend).

An ``INJECT`` case carries no packets: its input is the list of completion
entries in ``case.hw``. These mutators change that list the way the packet
mutators change packets, using the entry model in :mod:`pmdfuzz.mock`.

Field-level mutation needs to know which entry layout the queue under test
uses; it is passed as ``ctx.form`` (see :class:`pmdfuzz.mut.MutContext`).
Without it only the raw-byte mutators apply.
"""

from __future__ import annotations

from .. import proto as P
from ..model import Case, HwDesc
from .base import MutContext, Mutator

#: entries per case; the fake ring of the mock backend holds far more, but a
#: finding is easier to read from a short list
MAX_ENTRIES = 64

# The weights below are relative to the other mutators only on a case that
# carries hardware descriptors and no packets; such a case is dropped from
# the pool of every other case, so they do not disturb packet fuzzing. They
# are high because the entries are that case's only input.


def _entries(case: Case) -> list:
    return [(i, h) for i, h in enumerate(case.hw) if h.kind == P.HwKind.CQE]


def _with_hw(case: Case, index: int, hw: HwDesc) -> Case:
    hw_list = list(case.hw)
    hw_list[index] = hw
    return case.with_(hw=tuple(hw_list))


class HwFields(Mutator):
    """Change whole fields of one entry: boundary values, bit flips, contradictions."""

    name = "hw_fields"
    weight = 50.0
    needs = "hw"

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        from ..mock import mut as M
        entries = _entries(case)
        if not entries:
            return case
        i, hw = ctx.rng.choice(entries)
        if ctx.form is None:
            return self.done(_with_hw(case, i, M.raw_flip(hw, ctx.rng)),
                             f"entry {i}: raw bit flip (entry form unknown)")
        try:
            new = M.mutate_fields(hw, ctx.form, ctx.rng, k=ctx.rng.randint(1, 2))
        except Exception:               # noqa: BLE001 - an entry the layout cannot hold
            new = M.mutate_raw(hw, ctx.rng)
        return self.done(_with_hw(case, i, new), f"entry {i}: fields changed")


class HwRaw(Mutator):
    """Flip, cut or extend the raw bytes of one entry."""

    name = "hw_raw"
    weight = 25.0
    needs = "hw"

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        from ..mock import mut as M
        entries = _entries(case)
        if not entries:
            return case
        i, hw = ctx.rng.choice(entries)
        new = M.mutate_raw(hw, ctx.rng, k=ctx.rng.randint(1, 2))
        return self.done(_with_hw(case, i, new),
                         f"entry {i}: {len(hw.data)} -> {len(new.data)} raw byte(s)")


class HwCount(Mutator):
    """Drop, duplicate or add an entry."""

    name = "hw_count"
    weight = 15.0
    needs = "hw"

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        from ..mock import gen as G
        if not case.hw:
            return case
        entries = _entries(case)
        r = ctx.rng.random()
        if len(entries) > 1 and r < 0.35:
            i = ctx.rng.choice(entries)[0]
            hw_list = list(case.hw)
            del hw_list[i]
            return self.done(case.with_(hw=tuple(hw_list)), f"entry {i} removed")
        if entries and r < 0.7:
            i, hw = ctx.rng.choice(entries)
            if len(entries) >= MAX_ENTRIES:
                return case
            hw_list = list(case.hw)
            hw_list.insert(i, hw)
            return self.done(case.with_(hw=tuple(hw_list)), f"entry {i} duplicated")
        if len(entries) >= MAX_ENTRIES:
            return case
        form = ctx.form or "separate"
        if ctx.rng.random() < 0.5:
            new = G.valid(form, ctx.rng)
            what = "valid entry added"
        else:
            new = ctx.rng.choice(G.boundary(form, _buf_len(ctx), ctx.rng))
            what = "edge entry added"
        return self.done(case.with_(hw=case.hw + (new,)), what)


class HwOwner(Mutator):
    """Toggle VERBATIM: the harness then leaves the owner bit as the bytes have it."""

    name = "hw_owner"
    weight = 12.0
    needs = "hw"

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.hw:
            return case
        flags = case.hw_flags ^ P.HW_F_VERBATIM
        what = "owner bit left as written" if flags & P.HW_F_VERBATIM else "owner bit set by the harness"
        return self.done(case.with_(hw_flags=flags), what)


class HwFill(Mutator):
    """Change, add or remove the pattern the receive buffers are pre-filled with."""

    name = "hw_fill"
    weight = 8.0
    needs = "hw"

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.hw:
            return case
        index = next((i for i, h in enumerate(case.hw) if h.kind == P.HwKind.FILL), None)
        r = ctx.rng.random()
        if index is not None and r < 0.25:
            hw_list = list(case.hw)
            del hw_list[index]
            return self.done(case.with_(hw=tuple(hw_list)), "fill pattern removed")
        length = ctx.rng.choice((1, 2, 4, 8, 16, 64, 256))
        if ctx.rng.random() < 0.5:
            data = bytes([ctx.rng.getrandbits(8)]) * length
        else:
            data = bytes(ctx.rng.getrandbits(8) for _ in range(length))
        fill = HwDesc(kind=P.HwKind.FILL, data=data)
        if index is None:
            return self.done(case.with_(hw=case.hw + (fill,)),
                             f"fill pattern added ({length} byte(s))")
        return self.done(_with_hw(case, index, fill),
                         f"fill pattern changed ({length} byte(s))")


def _buf_len(ctx: MutContext) -> int:
    from ..mock.gen import DEFAULT_BUF_LEN
    caps = ctx.caps
    if caps is None:
        return DEFAULT_BUF_LEN
    room = int(getattr(caps, "data_room_size", 0) or 0)
    headroom = int(getattr(caps, "headroom", 0) or 0)
    return room - headroom if room > headroom > 0 else DEFAULT_BUF_LEN


HW_MUTATORS = [HwFields(), HwRaw(), HwCount(), HwOwner(), HwFill()]
