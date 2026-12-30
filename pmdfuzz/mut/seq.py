"""Mutators for the operation sequence: control plane and mbuf library.

An operation is an opcode plus packed arguments, laid out as documented next
to each ``FZ_OP_*`` in ``proto/fuzzproto.h``. Operations run before the
packets of a case, so a sequence such as ``DEV_STOP`` followed by a
transmission is a legitimate thing to try.

Mbuf operations address the worker's scratch table by handle. The sequences
here assume that the table is empty at the start of every case and that
``MBUF_ALLOC`` for ``n`` mbufs returns the handles ``0 .. n-1``; operations
without an allocation use small or out-of-range handles on purpose.
"""

from __future__ import annotations

import warnings

from .. import proto as P
from ..model import Case, Op, make_op
from .base import MutContext, Mutator, pick

MAX_OPS = P.MAX_OPS


def _append(case: Case, ops) -> Case:
    """Add operations at the end, keeping the newest ``MAX_OPS``."""
    all_ops = list(case.ops) + list(ops)
    if len(all_ops) > MAX_OPS:
        all_ops = all_ops[-MAX_OPS:]
    return case.with_(ops=tuple(all_ops))


def _mac(rng) -> bytes:
    kind = rng.choice(("unicast", "unicast", "multicast", "broadcast", "zero"))
    body = rng.randbytes(6)
    if kind == "unicast":
        return bytes([body[0] & 0xFE]) + body[1:]
    if kind == "multicast":
        return bytes([body[0] | 0x01]) + body[1:]
    if kind == "broadcast":
        return b"\xff" * 6
    return b"\x00" * 6


def _handle(rng, valid: int = 0) -> int:
    """A scratch-table handle: valid ones first, then out-of-range ones."""
    if valid and rng.random() < 0.8:
        return rng.randrange(valid)
    return rng.choice((0, 1, 2, 7, 8, 255, 256, 65535, 0xFFFFFFFFFFFFFFFF))


class DevCycle(Mutator):
    """Start, stop or reset the device before the packets go out."""

    name = "dev_cycle"
    weight = 0.7

    _SEQS = (("DEV_START",), ("DEV_STOP", "DEV_START"), ("DEV_STOP",),
             ("DEV_RESET",), ("DEV_START", "DEV_STOP", "DEV_START"),
             ("HARDWARE_RESET",))

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        seq = ctx.rng.choice(self._SEQS)
        return self.done(_append(case, [make_op(name) for name in seq]),
                         " ".join(seq))


class MtuSet(Mutator):
    """Call ``mtu_set`` with a limit value."""

    name = "mtu_set"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        value = pick(ctx, ctx.profile.mtu, 1500)
        if ctx.rng.random() < 0.3:
            value = max(0, value + ctx.rng.choice((-1, 1)))
        return self.done(_append(case, [make_op("MTU_SET", ("u32", value & 0xFFFFFFFF))]),
                         f"MTU_SET {value}")


class MacOps(Mutator):
    """Set, add or remove a MAC address."""

    name = "mac_ops"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        mac = _mac(ctx.rng)
        kind = ctx.rng.choice(("MAC_SET", "MAC_ADD", "MAC_REMOVE"))
        if kind == "MAC_ADD":
            pool = ctx.rng.choice((0xFFFFFFFF, 0, 1, 127, 128))
            op = make_op("MAC_ADD", mac, ("u32", pool))
        else:
            op = make_op(kind, mac)
        return self.done(_append(case, [op]),
                         f"{kind} {':'.join(f'{b:02x}' for b in mac)}")


class VlanFilter(Mutator):
    """Toggle a VLAN filter entry."""

    name = "vlan_filter"
    weight = 0.8

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        vid = ctx.rng.choice((0, 1, 100, 4094, 4095, 4096, 65535))
        on = ctx.rng.randrange(2)
        return self.done(
            _append(case, [make_op("VLAN_FILTER_SET", ("u16", vid), ("u8", on))]),
            f"VLAN_FILTER_SET {vid} {'on' if on else 'off'}")


class VlanOffload(Mutator):
    """Legacy VLAN offload call (unsupported on 24.11 and later)."""

    name = "vlan_offload"
    weight = 0.3

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        flags = ctx.rng.choice((0, 1, 2, 4, 7, 0xFFFF))
        return self.done(
            _append(case, [make_op("VLAN_OFFLOAD_SET", ("u16", flags))]),
            f"VLAN_OFFLOAD_SET {flags:#x}")


class VlanTpid(Mutator):
    """Set the outer or inner VLAN TPID."""

    name = "vlan_tpid"
    weight = 0.3

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        tpid = ctx.rng.choice((0x8100, 0x88A8, 0x9100, 0x0000, 0xFFFF))
        inner = ctx.rng.randrange(2)
        return self.done(
            _append(case, [make_op("VLAN_TPID_SET", ("u16", tpid), ("u8", inner))]),
            f"VLAN_TPID_SET {tpid:#x} inner={inner}")


class RssReta(Mutator):
    """Rewrite the RSS redirection table."""

    name = "rss_reta"
    weight = 0.8

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        size = ctx.rng.choice((0, 1, 128, 256, 256, 512))
        queues = max(1, ctx.caps.max_rx_queues if ctx.caps else 8)
        entries = [ctx.rng.randrange(queues) if ctx.rng.random() < 0.8
                   else ctx.rng.choice((queues, 0xFFFF, 0)) for _ in range(size)]
        return self.done(
            _append(case, [make_op("RSS_RETA_UPDATE", ("u16", size), entries)]),
            f"RSS_RETA_UPDATE size={size}")


class RssHash(Mutator):
    """Change the RSS hash types through the control plane."""

    name = "rss_hash"
    weight = 0.7

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if ctx.caps is not None and ctx.caps.rss_offload_capa:
            base = ctx.caps.rss_offload_capa
        else:
            base = ctx.abi.mask("rss", getattr(ctx.profile, "rss_types", ()))
        mask = 0
        for bit in range(64):
            if base & (1 << bit) and ctx.rng.random() < 0.5:
                mask |= 1 << bit
        return self.done(_append(case, [make_op("RSS_HASH_UPDATE", ("u64", mask))]),
                         f"RSS_HASH_UPDATE {mask:#x}")


class UdpTunnelPort(Mutator):
    """Register or remove a UDP tunnel port."""

    name = "udp_tunnel_port"
    weight = 0.7

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        port = ctx.rng.choice((4789, 6081, 4790, 0, 1, 65535))
        proto = ctx.rng.choice((0, 1, 2, 255))
        kind = ctx.rng.choice(("UDP_TUNNEL_PORT_ADD", "UDP_TUNNEL_PORT_DEL"))
        return self.done(
            _append(case, [make_op(kind, ("u16", port), ("u8", proto))]),
            f"{kind} port={port} proto={proto}")


class QueryOps(Mutator):
    """Read-only queries with valid and invalid queue ids."""

    name = "query_ops"
    weight = 0.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        queue = ctx.rng.choice((0, 0, 1, 2, 15, 16, 65535))
        kind = ctx.rng.choice(("LINK_GET", "STATS_GET", "READ_CLOCK",
                               "RX_BURST_MODE_GET", "TX_BURST_MODE_GET",
                               "QUEUE_STATE"))
        if kind in ("LINK_GET", "STATS_GET", "READ_CLOCK"):
            op = make_op(kind)
        elif kind == "QUEUE_STATE":
            op = make_op(kind, ("u8", ctx.rng.randrange(2)), ("u16", queue))
        else:
            op = make_op(kind, ("u16", queue))
        return self.done(_append(case, [op]), f"{kind} queue={queue}")


class PfcEeprom(Mutator):
    """Priority flow control and EEPROM access."""

    name = "pfc_eeprom"
    weight = 0.3

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        rng = ctx.rng
        kind = rng.choice(("PRIORITY_FLOW_CTRL_SET", "EEPROM_READ", "EEPROM_WRITE"))
        if kind == "PRIORITY_FLOW_CTRL_SET":
            op = make_op(kind, ("u8", rng.choice((0, 1, 7, 8, 255))),
                         ("u8", rng.randrange(2)),
                         ("u16", rng.choice((0, 1, 65535))), _mac(rng))
        elif kind == "EEPROM_READ":
            op = make_op(kind, ("u32", rng.choice((0, 1, 0xFFFF, 0xFFFFFFFF))),
                         ("u32", rng.choice((0, 1, 256, 65535))))
        else:
            op = make_op(kind, ("u32", rng.choice((0, 1, 0xFFFF))),
                         rng.randbytes(rng.randint(0, 32)))
        return self.done(_append(case, [op]), kind)


class FlowOps(Mutator):
    """Validate and create an ``rte_flow`` rule.

    Uses :mod:`pmdfuzz.flow` when it is installed; without it the case is
    left unchanged.
    """

    name = "flow_ops"
    weight = 1.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        try:
            from ..flow import gen as flow_gen
            from ..flow import ops as flow_ops
            rule = flow_gen.random_rule(ctx.rng, ctx.profile,
                                        valid=ctx.rng.random() < 0.7)
            ops = list(flow_ops.to_ops(rule))
        except Exception as exc:      # optional package: never break a campaign for it
            warnings.warn(f"flow mutator skipped: {exc!r}")
            return case
        if ctx.rng.random() < 0.3:
            ops.append(make_op("FLOW_DESTROY", ("u64", ctx.rng.choice((0, 1, 0xFFFFFFFF)))))
        if ctx.rng.random() < 0.1:
            ops.append(make_op("FLOW_FLUSH"))
        return self.done(_append(case, ops), "flow validate + create")


class MbufOps(Mutator):
    """Exercise the mbuf library: allocate, clone, attach, trim, free."""

    name = "mbuf_ops"
    weight = 1.2

    _SEQS = (
        ("ALLOC", "FREE"),
        ("ALLOC", "CLONE", "FREE", "FREE"),
        ("ALLOC", "ATTACH_EXTBUF", "FREE"),
        ("ALLOC", "APPEND", "TRIM", "FREE"),
        ("ALLOC", "PREPEND", "ADJ", "FREE"),
        ("ALLOC", "READ", "SANITY", "DUMP", "FREE"),
        ("ALLOC", "COPY", "LINEARIZE", "FREE", "FREE"),
        ("ALLOC", "ATTACH", "FREE"),
        ("ALLOC", "REALLOC", "FREE"),
        ("ALLOC", "CHAIN", "FREE"),
        ("ALLOC", "CONTIGUOUS", "FREE_SEG", "FREE"),
        ("ALLOC", "DYNFIELD_REGISTER", "DYNFIELD_SET", "DYNFIELD_GET", "FREE"),
        ("FREE",), ("FREE_SEG",), ("READ",), ("CLONE",), ("ATTACH",), ("APPEND",),
        ("PREPEND",), ("TRIM",), ("ADJ",), ("COPY",), ("LINEARIZE",), ("REALLOC",),
        ("CHAIN",), ("DYNFIELD_GET",), ("DYNFIELD_SET",),
    )
    _LENS = (0, 1, 2, 63, 64, 65, 128, 2047, 2048, 65535)

    def _op(self, name: str, rng, handles: dict) -> Op:
        code = P.Opcode["MBUF_" + name]
        n_alloc = handles.get("_allocs", 0)
        if code == P.Opcode.MBUF_ALLOC:
            n = rng.randint(1, 4)
            handles["_allocs"] = n_alloc + 1
            handles[n_alloc] = n            # the first handle this allocation returns
            return make_op(code, ("u32", n))
        h = _handle(rng, handles.get("_allocs", 0))
        if code in (P.Opcode.MBUF_CLONE,):
            return make_op(code, ("u64", h), ("u32", rng.randint(1, 4)))
        if code == P.Opcode.MBUF_ATTACH:
            return make_op(code, ("u64", h), ("u64", _handle(rng, handles.get("_allocs", 0))))
        if code == P.Opcode.MBUF_ATTACH_EXTBUF:
            return make_op(code, ("u64", h),
                           ("u32", rng.choice((0, 1, 512, 2048, 65535))))
        if code == P.Opcode.MBUF_READ:
            return make_op(code, ("u64", h), ("u32", rng.choice((0, 1, 64, 65535))),
                           ("u32", rng.choice((0, 1, 64, 65535))))
        if code in (P.Opcode.MBUF_PREPEND, P.Opcode.MBUF_APPEND, P.Opcode.MBUF_ADJ,
                    P.Opcode.MBUF_TRIM):
            return make_op(code, ("u64", h), ("u16", rng.choice(self._LENS)))
        if code == P.Opcode.MBUF_REALLOC:
            return make_op(code, ("u64", h), ("u16", rng.choice(self._LENS)))
        if code == P.Opcode.MBUF_CHAIN:
            return make_op(code, ("u64", h), ("u64", _handle(rng, handles.get("_allocs", 0))))
        if code == P.Opcode.MBUF_DYNFIELD_REGISTER:
            return make_op(code, ("u32", rng.choice((1, 2, 4, 8))),
                           b"pmdfuzz_" + rng.randbytes(4))
        if code in (P.Opcode.MBUF_DYNFIELD_GET, P.Opcode.MBUF_DYNFIELD_SET):
            args = [("u64", h),
                    ("u16", rng.choice((0, 8, 64, 88, 96, 127, 128, 65535))),
                    ("u8", rng.choice((1, 2, 4, 8, 16)))]
            if code == P.Opcode.MBUF_DYNFIELD_SET:
                args.append(("u64", rng.getrandbits(64)))
            return make_op(code, *args)
        return make_op(code, ("u64", h))      # FREE, FREE_SEG, COPY, LINEARIZE, ...

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        seq = ctx.rng.choice(self._SEQS)
        handles: dict = {"_allocs": 0}
        ops = [self._op(name, ctx.rng, handles) for name in seq]
        return self.done(_append(case, ops), " ".join(seq))


class OpShuffle(Mutator):
    """Reorder the operations of a case."""

    name = "op_shuffle"
    weight = 0.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if len(case.ops) < 2:
            return case
        ops = list(case.ops)
        ctx.rng.shuffle(ops)
        return self.done(case.with_(ops=tuple(ops)), "operations shuffled")


class OpDrop(Mutator):
    """Remove one operation."""

    name = "op_drop"
    weight = 0.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.ops:
            return case
        k = ctx.rng.randrange(len(case.ops))
        ops = case.ops[:k] + case.ops[k + 1:]
        return self.done(case.with_(ops=ops), f"operation {k} removed")


class OpDup(Mutator):
    """Repeat one operation."""

    name = "op_dup"
    weight = 0.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.ops:
            return case
        k = ctx.rng.randrange(len(case.ops))
        ops = case.ops[:k + 1] + (case.ops[k],) + case.ops[k + 1:]
        return self.done(case.with_(ops=ops), f"operation {k} repeated")


class OpClear(Mutator):
    """Drop every operation."""

    name = "op_clear"
    weight = 0.3

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.ops:
            return case
        return self.done(case.with_(ops=()), "operations cleared")


SEQ_MUTATORS = [DevCycle(), MtuSet(), MacOps(), VlanFilter(), VlanOffload(),
                VlanTpid(), RssReta(), RssHash(), UdpTunnelPort(), QueryOps(),
                PfcEeprom(), FlowOps(), MbufOps(), OpShuffle(), OpDrop(), OpDup(),
                OpClear()]
