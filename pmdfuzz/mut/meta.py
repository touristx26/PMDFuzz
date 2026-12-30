"""Mutators for the mbuf metadata: flags, lengths, forced fields, hashes.

The interesting values come from the PMD profile (see
:mod:`pmdfuzz.mut.profiles`): segment counts around the hinic3 chain walks,
``tso_segsz`` at its limits, first-segment lengths at the compact-WQE limit,
packet lengths around 65536, and mbuf lengths that disagree with the bytes.
"""

from __future__ import annotations

from .. import proto as P
from ..model import Case, DynField, offload
from .base import (MAX_DYN, MutContext, Mutator, boundary, pick, pick_pkt, u16,
                   with_cfg, with_meta)

_L4_FIELDS = ("TX_TCP_CKSUM", "TX_SCTP_CKSUM", "TX_UDP_CKSUM")
_TUNNEL_FIELDS = ("TX_TUNNEL_VXLAN", "TX_TUNNEL_GRE", "TX_TUNNEL_IPIP",
                  "TX_TUNNEL_GENEVE", "TX_TUNNEL_MPLSINUDP", "TX_TUNNEL_VXLAN_GPE",
                  "TX_TUNNEL_GTP", "TX_TUNNEL_ESP", "TX_TUNNEL_IP", "TX_TUNNEL_UDP")
_INTERESTING = ("TX_TCP_SEG", "TX_UDP_SEG", "TX_IP_CKSUM", "TX_IPV4", "TX_IPV6",
                "TX_VLAN", "TX_QINQ", "TX_OUTER_IP_CKSUM", "TX_OUTER_IPV4",
                "TX_OUTER_IPV6", "TX_OUTER_UDP_CKSUM", "TX_SEC_OFFLOAD",
                "TX_MACSEC", "TX_IEEE1588_TMST")

#: width of the length bitfields in struct rte_mbuf
_LEN_WIDTH = {"l2_len": 0x7F, "l3_len": 0x1FF, "l4_len": 0xFF}

_FORCED = ("pkt_len", "data_len", "nb_segs", "refcnt", "port", "priv_size",
           "data_off", "buf_len")


def _l4_mask(abi) -> int:
    return abi.mbuf_tx.get("TX_L4_MASK", 3 << 52)


def _tunnel_mask(abi) -> int:
    return abi.mbuf_tx.get("TX_TUNNEL_MASK", 0xF << 45)


class FlagTweak(Mutator):
    """Add, remove or replace one TX offload flag."""

    name = "flag_tweak"
    weight = 2.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        t = ctx.abi.mbuf_tx
        flags = pkt.meta.ol_flags
        action = ctx.rng.choice(("add", "add", "remove", "remove", "l4", "tunnel",
                                 "bit", "clear", "ip"))
        if action == "add":
            name = ctx.rng.choice(_INTERESTING + _L4_FIELDS + _TUNNEL_FIELDS)
            if name in _L4_FIELDS:
                new = (flags & ~_l4_mask(ctx.abi)) | t[name]
            elif name in _TUNNEL_FIELDS:
                new = (flags & ~_tunnel_mask(ctx.abi)) | t[name]
            else:
                new = flags | t[name]
            if new == flags:
                return case          # the flag was already there
            flags = new
            what = f"+{name}"
        elif action == "remove":
            names = [n for n in ctx.abi.names("mbuf_tx", flags)
                     if not n.startswith("bit") and t.get(n)]
            if not names:
                return case
            name = ctx.rng.choice(names)
            flags &= ~t[name]
            what = f"-{name}"
        elif action == "l4":
            mask = _l4_mask(ctx.abi)
            choices = [v for v in (0,) + tuple(t[n] for n in _L4_FIELDS)
                       if v != (flags & mask)]
            if not choices:
                return case
            value = ctx.rng.choice(choices)
            flags = (flags & ~mask) | value
            what = f"l4 checksum field {value:#x}"
        elif action == "tunnel":
            mask = _tunnel_mask(ctx.abi)
            choices = [v for v in (0,) + tuple(t[n] for n in _TUNNEL_FIELDS)
                       if v != (flags & mask)]
            if not choices:
                return case
            value = ctx.rng.choice(choices)
            flags = (flags & ~mask) | value
            what = f"tunnel field {value:#x}"
        elif action == "bit":
            bit = ctx.rng.randrange(64)
            flags ^= 1 << bit
            what = f"bit {bit} flipped"
        elif action == "clear":
            flags = 0
            what = "all flags cleared"
        else:
            swap = (flags & ~t["TX_IPV4"] & ~t["TX_IPV6"]) \
                | (t["TX_IPV6"] if flags & t["TX_IPV4"] else t["TX_IPV4"])
            flags = swap if ctx.rng.random() < 0.6 else flags | t["TX_IPV4"] | t["TX_IPV6"]
            what = "IP version flags changed"
        return self.done(with_meta(case, i, ol_flags=flags), what)


class LengthTweak(Mutator):
    """Change one declared header length so that it disagrees with the bytes."""

    name = "length_tweak"
    weight = 2.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        field = ctx.rng.choice(("l2_len", "l3_len", "l4_len", "l2_len", "l3_len",
                                "l4_len", "outer_l2_len", "outer_l3_len"))
        current = getattr(pkt.meta, field)
        value = boundary(ctx, getattr(ctx.profile, field, None), current)
        if field in _LEN_WIDTH:
            value &= _LEN_WIDTH[field]
        if value == current:
            value = (current + 1) & _LEN_WIDTH.get(field, 0xFFFF)
        return self.done(with_meta(case, i, **{field: value}),
                         f"{field} {current}->{value}")


class TsoSegsz(Mutator):
    """Move ``tso_segsz`` to a limit or just off it."""

    name = "tso_segsz"
    weight = 1.2

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        current = pkt.meta.tso_segsz
        r = ctx.rng.random()
        if r < 0.6:
            value = pick(ctx, ctx.profile.tso_segsz, current)
        elif r < 0.85:
            value = current + ctx.rng.choice((-1, 1, -2, 2))
        else:
            value = ctx.rng.randrange(0, 0x4001)
        value = u16(max(0, value))
        if value == current:
            value = u16(current + 1)
        return self.done(with_meta(case, i, tso_segsz=value),
                         f"tso_segsz {current}->{value}")


class ForceFields(Mutator):
    """Force mbuf fields the builder would otherwise derive."""

    name = "force_fields"
    weight = 3.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        updates, notes = {}, []
        for _ in range(1 if ctx.rng.random() < 0.6 else 2):
            field = ctx.rng.choice(_FORCED)
            if ctx.rng.random() < 0.08:
                updates[field] = None
                notes.append(f"{field} unforced")
                continue
            value, note = self._value(field, pkt, ctx)
            updates[field] = value
            notes.append(note)
        return self.done(with_meta(case, i, **updates), "; ".join(notes))

    def _value(self, field: str, pkt, ctx: MutContext):
        rng = ctx.rng
        first = pkt.segs[0].length if pkt.segs else 0
        actual = {"pkt_len": pkt.pkt_len, "nb_segs": pkt.n_segs,
                  "data_len": first}.get(field)
        if field == "port":
            return rng.choice((0, 0, 1, 2, 65535)), "port forced"
        if field == "priv_size":
            return rng.choice((0, 1, 16, 64, 128, 65535)), "priv_size forced"
        values = getattr(ctx.profile, field, None)
        if field == "nb_segs" and actual is not None and rng.random() < 0.5:
            value = actual + rng.choice((-2, -1, 1, 2))
            note = f"nb_segs {actual}->{value} (chain length lie)"
        elif values and rng.random() < 0.7:
            value = rng.choice(values)
            note = f"{field} forced to {value}"
        elif actual is not None:
            value = actual + rng.choice((-2, -1, 1, 2, 37, 38))
            note = f"{field} {actual}->{value}"
        else:
            value = rng.randrange(0, 65536)
            note = f"{field} forced to {value}"
        value = max(0, value)
        if field == "pkt_len":
            # struct rte_mbuf.pkt_len and the wire field are 32 bits wide
            return value & 0xFFFFFFFF, note
        return u16(value), note


class VlanTci(Mutator):
    """Change the VLAN tags the mbuf asks the PMD to insert."""

    name = "vlan_tci"
    weight = 0.8

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        field = ctx.rng.choice(("vlan_tci", "vlan_tci", "vlan_tci_outer"))
        current = getattr(pkt.meta, field)
        value = pick(ctx, ctx.profile.vlan_tci, 0)
        if ctx.rng.random() < 0.3:
            value = ctx.rng.randrange(0, 65536)
        value = u16(value)
        if value == current:
            value = u16(current + 1)
        return self.done(with_meta(case, i, **{field: value}),
                         f"{field} {current}->{value}")


class PacketType(Mutator):
    """Set ``packet_type``; the hinic3 TX path reads its tunnel bits."""

    name = "packet_type"
    weight = 0.7

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        value = pick(ctx, ctx.profile.packet_type, 0)
        if ctx.rng.random() < 0.3:
            value = ctx.rng.getrandbits(32)
        value &= 0xFFFFFFFF
        if value == pkt.meta.packet_type:
            value = (value + 1) & 0xFFFFFFFF
        return self.done(with_meta(case, i, packet_type=value),
                         f"packet_type {pkt.meta.packet_type:#x}->{value:#x}")


class HashFields(Mutator):
    """Scramble the hash, timestamp and user data fields."""

    name = "hash_fields"
    weight = 0.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        rng = ctx.rng
        field = rng.choice(("rss", "fdir", "timestamp", "userdata", "userdata2"))

        def value(bits: int, current: int) -> int:
            for _ in range(8):
                v = rng.choice((0, 1, (1 << bits) - 1, rng.getrandbits(bits)))
                if v != current:
                    return v
            return current ^ 1

        if field == "rss":
            updates = {"rss": value(32, pkt.meta.rss)}
        elif field == "fdir":
            updates = {"fdir_lo": value(32, pkt.meta.fdir_lo),
                       "fdir_hi": value(32, pkt.meta.fdir_hi)}
        elif field == "timestamp":
            updates = {"timestamp": value(64, pkt.meta.timestamp)}
        else:
            updates = {field: value(64, getattr(pkt.meta, field))}
        return self.done(with_meta(case, i, **updates), f"{field} changed")


class DynFieldWrite(Mutator):
    """Add or replace a raw mbuf dynfield write."""

    name = "dynfield"
    weight = 0.7

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        rng = ctx.rng
        size = rng.choice((1, 2, 4, 8, 8))
        limit = getattr(ctx.profile, "mbuf_size", 128)
        if rng.random() < 0.15:
            off = rng.randrange(max(1, limit - size), limit + 16)   # past the end
        else:
            off = rng.randrange(0, max(1, limit - size + 1))
        value = rng.choice((0, 1, (1 << (8 * size)) - 1, rng.getrandbits(8 * size)))
        dyn = list(pkt.meta.dynfields)
        if dyn and rng.random() < 0.5:
            dyn[rng.randrange(len(dyn))] = DynField(off, size, value)
        elif len(dyn) < MAX_DYN:
            dyn.append(DynField(off, size, value))
        else:
            return case
        return self.done(with_meta(case, i, dynfields=tuple(dyn)),
                         f"dynfield off={off} size={size} value={value:#x}")


class OffloadStrip(Mutator):
    """Take every offload flag off a packet, leaving the port configured."""

    name = "offload_strip"
    weight = 0.6

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        if not pkt.meta.ol_flags:
            return case
        return self.done(with_meta(case, i, ol_flags=0), "all offload flags removed")


class OffloadSwapL4(Mutator):
    """Point the L4 checksum offload at a different protocol."""

    name = "offload_swap_l4"
    weight = 0.8

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        t = ctx.abi.mbuf_tx
        value = ctx.rng.choice(tuple(t[n] for n in _L4_FIELDS) + (0,))
        flags = (pkt.meta.ol_flags & ~_l4_mask(ctx.abi)) | value
        if flags == pkt.meta.ol_flags:
            return case
        return self.done(with_meta(case, i, ol_flags=flags),
                         f"L4 checksum field {value:#x}")


class NearValid(Mutator):
    """Break exactly one requirement of an otherwise valid packet.

    Candidates are tried in random order; the first one after which
    ``check_tx`` reports exactly one error-severity violation is kept. A
    packet that is already inconsistent is left alone.
    """

    name = "near_valid"
    weight = 2.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        if any(v.severity == "error" for v in offload.check_tx(pkt, case.cfg)):
            return case
        candidates = self._candidates(case, i, pkt, ctx)
        ctx.rng.shuffle(candidates)
        for what, new_case, new_pkt in candidates:
            errors = [v for v in offload.check_tx(new_pkt, new_case.cfg)
                      if v.severity == "error"]
            if len(errors) == 1:
                return self.done(new_case, f"{what} -> {errors[0].code}")
        return case

    def _candidates(self, case: Case, i: int, pkt, ctx: MutContext):
        t = ctx.abi.mbuf_tx
        flags = pkt.meta.ol_flags
        out = []
        rules = offload.triggered_rules(flags, ctx.abi)
        for rule in rules:
            bit = ctx.abi.tx_offload.get(rule.port)
            if bit and (case.cfg.tx_offloads & bit):
                new = with_cfg(case, tx_offloads=case.cfg.tx_offloads & ~bit)
                out.append((f"port offload {rule.port} off", new, new.pkts[i]))
        for name in ctx.abi.names("mbuf_tx", flags):
            if name.startswith("bit") or not t.get(name):
                continue
            new = with_meta(case, i, ol_flags=flags & ~t[name])
            out.append((f"mbuf flag {name} cleared", new, new.pkts[i]))
        for field in ("l2_len", "l3_len", "l4_len"):
            new = with_meta(case, i, **{field: getattr(pkt.meta, field) + 1})
            out.append((f"{field} + 1", new, new.pkts[i]))
        if any(r.tso for r in rules):
            new = with_meta(case, i, tso_segsz=0)
            out.append(("tso_segsz 0", new, new.pkts[i]))
        if any(r.tunnel for r in rules) and (pkt.meta.outer_l2_len or pkt.meta.outer_l3_len):
            new = with_meta(case, i, outer_l2_len=0, outer_l3_len=0)
            out.append(("outer lengths 0", new, new.pkts[i]))
        multi = ctx.abi.tx_offload.get("MULTI_SEGS", 0)
        if pkt.n_segs > 1 and multi and (case.cfg.tx_offloads & multi):
            new = with_cfg(case, tx_offloads=case.cfg.tx_offloads & ~multi)
            out.append(("port offload MULTI_SEGS off", new, new.pkts[i]))
        new = with_meta(case, i, ol_flags=flags | t["TX_IPV4"] | t["TX_IPV6"])
        out.append(("both IP version flags", new, new.pkts[i]))
        return out


META_MUTATORS = [FlagTweak(), LengthTweak(), TsoSegsz(), ForceFields(), VlanTci(),
                 PacketType(), HashFields(), DynFieldWrite(), OffloadStrip(),
                 OffloadSwapL4(), NearValid()]
