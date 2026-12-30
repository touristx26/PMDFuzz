"""Mutators for the packet bytes.

Byte-level mutators never touch the 16 bytes at ``tag_off`` (the worker
overwrites them with the tag) and, when ``ctx.protect_l2`` is set, never the
Ethernet addresses. Mutators that change real header lengths update
``Truth`` and the declared mbuf lengths together, so the packet stays
self-consistent; :class:`~pmdfuzz.mut.meta.LengthTweak` is what makes the
declared lengths disagree with the bytes.
"""

from __future__ import annotations

import struct
from dataclasses import replace

from .. import proto as P
from ..abi.dpdk_24_11 import (ETH_P_IP, ETH_P_IPV6, ETH_P_QINQ, ETH_P_VLAN,
                              IPPROTO_GRE, IPPROTO_ICMP, IPPROTO_ICMPV6,
                              IPPROTO_SCTP, IPPROTO_TCP, IPPROTO_UDP)
from ..gen import packet as pk
from ..model import Case
from .base import (MutContext, Mutator, header_len, is_protected, pick_pkt, splice,
                   tag_range, with_pkt, write_bytes)

_BYTE_VALUES = (0x00, 0xFF, 0x80, 0x7F, 0x01)
_PORTS = (0, 1, 4789, 6081, 2152, 65535)
_LEN_WIDTH = {"l2_len": 0x7F, "l3_len": 0x1FF, "l4_len": 0xFF}


def _layer_fields(info, prefix: str) -> list:
    """(name, offset, width, values) for the fields of one IP layer."""
    out = []
    l3, l4 = info.l3_off, info.l4_off
    if info.eth_type == ETH_P_IP and info.l3_len >= 20:
        out += [
            (prefix + "ip.version_ihl", l3, 1, (0x40, 0x44, 0x45, 0x46, 0x4F, 0x00, 0xFF)),
            (prefix + "ip.tos", l3 + 1, 1, _BYTE_VALUES),
            (prefix + "ip.total_length", l3 + 2, 2, (0, 1, 20, 40, 0x7FFF, 0x8000, 0xFFFF)),
            (prefix + "ip.id", l3 + 4, 2, (0, 1, 0x8000, 0xFFFF)),
            (prefix + "ip.flags_frag", l3 + 6, 2, (0, 0x2000, 0x4000, 0x1FFF, 0x3FFF, 0xFFFF)),
            (prefix + "ip.ttl", l3 + 8, 1, (0, 1, 255)),
            (prefix + "ip.proto", l3 + 9, 1, (0, 1, 4, 6, 17, 41, 47, 132, 255)),
            (prefix + "ip.checksum", l3 + 10, 2, (0, 0xFFFF)),
            (prefix + "ip.src", l3 + 12, 4, (0, 0x7F000001, 0xE0000000, 0xFFFFFFFF)),
            (prefix + "ip.dst", l3 + 16, 4, (0, 0x7F000001, 0xE0000000, 0xFFFFFFFF)),
        ]
    elif info.eth_type == ETH_P_IPV6 and info.l3_len >= 40:
        out += [
            (prefix + "ip6.traffic_class", l3 + 1, 1, _BYTE_VALUES),
            (prefix + "ip6.payload_len", l3 + 4, 2, (0, 1, 0xFFFF)),
            (prefix + "ip6.next_header", l3 + 6, 1, (0, 6, 17, 43, 44, 60, 132, 255)),
            (prefix + "ip6.hop_limit", l3 + 7, 1, (0, 1, 255)),
            (prefix + "ip6.src", l3 + 8, 16, (0, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF)),
            (prefix + "ip6.dst", l3 + 24, 16, (0, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF)),
        ]
    if info.l4_len <= 0:
        return out
    proto = info.l4_proto
    if proto == IPPROTO_TCP and info.l4_len >= 20:
        out += [
            (prefix + "tcp.sport", l4, 2, _PORTS),
            (prefix + "tcp.dport", l4 + 2, 2, _PORTS),
            (prefix + "tcp.seq", l4 + 4, 4, (0, 1, 0xFFFFFFFF)),
            (prefix + "tcp.ack", l4 + 8, 4, (0, 1, 0xFFFFFFFF)),
            (prefix + "tcp.data_offset", l4 + 12, 1, (0x00, 0x40, 0x50, 0x60, 0xF0, 0xFF)),
            (prefix + "tcp.flags", l4 + 13, 1, (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x3F, 0xFF)),
            (prefix + "tcp.window", l4 + 14, 2, (0, 1, 65535)),
            (prefix + "tcp.checksum", l4 + 16, 2, (0, 0xFFFF)),
        ]
    elif proto == IPPROTO_UDP:
        out += [
            (prefix + "udp.sport", l4, 2, _PORTS),
            (prefix + "udp.dport", l4 + 2, 2, _PORTS),
            (prefix + "udp.length", l4 + 4, 2, (0, 1, 8, 0xFFFF)),
            (prefix + "udp.checksum", l4 + 6, 2, (0, 0xFFFF)),
        ]
    elif proto == IPPROTO_SCTP:
        out += [
            (prefix + "sctp.vtag", l4 + 4, 4, (0, 0xFFFFFFFF)),
            (prefix + "sctp.checksum", l4 + 8, 4, (0, 0xFFFFFFFF)),
        ]
    elif proto in (IPPROTO_ICMP, IPPROTO_ICMPV6):
        out += [
            (prefix + "icmp.type", l4, 1, (0, 3, 8, 128, 255)),
            (prefix + "icmp.code", l4 + 1, 1, _BYTE_VALUES),
            (prefix + "icmp.checksum", l4 + 2, 2, (0, 0xFFFF)),
        ]
    elif proto == IPPROTO_GRE:
        out += [
            (prefix + "gre.flags", l4, 2, (0, 0x2000, 0x8000, 0xFFFF)),
            (prefix + "gre.protocol", l4 + 2, 2, (0x0800, 0x86DD, 0x6558, 0xFFFF)),
        ]
    return out


def field_table(pkt) -> list:
    """Header fields of a packet as (name, offset, width, values).

    Positions come from parsing the bytes, not from ``Truth``, so the table
    is right even for a packet whose declared lengths are wrong. Tunnels
    contribute their outer and inner fields.
    """
    info = pk.parse_frame(pkt.data)
    if info.truncated:
        return []
    out = [("eth.type", 12, 2, (ETH_P_IP, ETH_P_IPV6, ETH_P_VLAN, ETH_P_QINQ,
                                0x8847, 0x8864, 0x0000, 0xFFFF))]
    if info.vlan_tags:
        out.append(("vlan.tci", 14, 2, (0, 1, 0x0FFF, 0x1000, 0xFFFF)))
    out += _layer_fields(info, "")
    if info.inner is not None:
        out += _layer_fields(info.inner, info.tunnel + ".")
    return [f for f in out if f[1] + f[2] <= len(pkt.data)]


class BitFlip(Mutator):
    """Flip a few bits anywhere in the packet."""

    name = "bit_flip"
    weight = 2.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        new = pkt
        for _ in range(ctx.rng.randint(1, 3)):
            if new.pkt_len == 0:
                break
            pos = ctx.rng.randrange(new.pkt_len)
            raw = bytes([new.data[pos] ^ (1 << ctx.rng.randrange(8))])
            res = write_bytes(new, pos, raw, ctx)
            if res is not None:
                new = res
        if new is pkt:
            return case
        return self.done(with_pkt(case, i, new), "bits flipped")


class ByteSet(Mutator):
    """Set single bytes to 0x00, 0xFF, 0x80, 0x7F or 0x01."""

    name = "byte_set"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        new = pkt
        for _ in range(ctx.rng.randint(1, 4)):
            if new.pkt_len == 0:
                break
            pos = ctx.rng.randrange(new.pkt_len)
            res = write_bytes(new, pos, bytes([ctx.rng.choice(_BYTE_VALUES)]), ctx)
            if res is not None:
                new = res
        if new is pkt:
            return case
        return self.done(with_pkt(case, i, new), "bytes set to boundary values")


class FieldMutate(Mutator):
    """Give one header field a boundary or random value."""

    name = "field_mutate"
    weight = 2.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        fields = field_table(pkt)
        if not fields:
            return case
        for _ in range(6):
            name, off, width, values = ctx.rng.choice(fields)
            if ctx.rng.random() < 0.7:
                value = ctx.rng.choice(values)
            else:
                value = ctx.rng.getrandbits(8 * width)
            raw = value.to_bytes(width, "big")
            new = write_bytes(pkt, off, raw, ctx)
            if new is not None:
                return self.done(with_pkt(case, i, new),
                                 f"{name} = {value:#x}")
        return case


class HeaderLen(Mutator):
    """Insert or remove a real header so that header lengths change.

    ``Truth`` and the declared mbuf lengths follow the bytes. Only plain
    (non-tunnel) packets are touched.
    """

    name = "header_len"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        tr = pkt.truth
        info = pk.parse_frame(pkt.data)
        if tr is None or info.truncated or info.inner is not None:
            return case
        ops = ["vlan+", "options+"]
        if tr.vlan_tags:
            ops.append("vlan-")
        if info.eth_type == ETH_P_IP and info.l3_len == 24:
            ops.append("options-")
        op = ctx.rng.choice(ops)
        if op == "vlan+":
            if info.l2_len != 14:
                return case
            tci = ctx.rng.randrange(0, 4096) | (ctx.rng.randrange(8) << 13)
            insert = struct.pack("!HH", ETH_P_VLAN, tci) + pkt.data[12:14]
            new = splice(pkt, 12, 2, insert, ctx)
            if new is None:
                return case
            return self._finish(case, i, new, 4, 0, 1, f"VLAN tag {tci:#x} inserted")
        if op == "vlan-":
            new = splice(pkt, 12, 6, pkt.data[16:18], ctx)
            if new is None:
                return case
            return self._finish(case, i, new, -4, 0, -1, "VLAN tag removed")
        if info.eth_type != ETH_P_IP or info.l3_len not in (20, 24):
            return case
        ihl = info.l3_len // 4
        if op == "options+":
            opts = bytes(ctx.rng.choice((0x01, 0x01, 0x00, 0x83)) for _ in range(4))
            new = splice(pkt, info.l3_off + 20, 0, opts, ctx)
            if new is None:
                return case
            new = write_bytes(new, info.l3_off, bytes([0x40 | (ihl + 1)]), ctx)
            if new is None:
                return case
            return self._finish(case, i, new, 0, 4, 0, "IPv4 options added")
        new = splice(pkt, info.l3_off + 20, 4, b"", ctx)
        if new is None:
            return case
        new = write_bytes(new, info.l3_off, bytes([0x40 | (ihl - 1)]), ctx)
        if new is None:
            return case
        return self._finish(case, i, new, 0, -4, 0, "IPv4 options removed")

    def _finish(self, case: Case, i: int, pkt, d_l2: int, d_l3: int, d_vlan: int,
                what: str) -> Case:
        tr = pkt.truth
        delta = d_l2 + d_l3
        truth = replace(tr, l2_len=max(0, tr.l2_len + d_l2),
                        l3_len=max(0, tr.l3_len + d_l3),
                        payload_off=max(0, tr.payload_off + delta),
                        vlan_tags=max(0, tr.vlan_tags + d_vlan))
        meta = pkt.meta.with_(l2_len=max(0, pkt.meta.l2_len + d_l2) & _LEN_WIDTH["l2_len"],
                              l3_len=max(0, pkt.meta.l3_len + d_l3) & _LEN_WIDTH["l3_len"])
        tag_off = None if pkt.tag_off is None else pkt.tag_off + delta
        new = pkt.with_(meta=meta, truth=truth, tag_off=tag_off)
        return self.done(with_pkt(case, i, new), what)


class Truncate(Mutator):
    """Cut bytes off the end, keeping the headers and the tag room."""

    name = "truncate"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        total = pkt.pkt_len
        tag = tag_range(pkt)
        floor = max(header_len(pkt), tag[1] if tag else 0)
        if total <= floor:
            return case
        cut = ctx.rng.choice((1, 2, 4, 16, total - floor,
                              ctx.rng.randint(1, total - floor)))
        keep = max(floor, total - cut)
        if keep >= total:
            return case
        new = splice(pkt, keep, total - keep, b"", ctx)
        if new is None:
            return case
        return self.done(with_pkt(case, i, new), f"truncated to {keep} bytes")


class Extend(Mutator):
    """Append payload up to a frame size boundary, or by a few bytes."""

    name = "extend"
    weight = 1.0

    _TARGETS = (64, 128, 256, 512, 1024, 1500, 1514, 1518, 2000, 9000, 9216, 9600)

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        total = pkt.pkt_len
        bigger = [t for t in self._TARGETS if t > total]
        if ctx.rng.random() < 0.7 and bigger:
            target = ctx.rng.choice(bigger)
        else:
            target = total + ctx.rng.choice((1, 2, 4, 16, 64, 1460))
        new = splice(pkt, total, 0, ctx.rng.randbytes(target - total), ctx)
        if new is None:
            return case
        return self.done(with_pkt(case, i, new), f"extended to {target} bytes")


class ChecksumBreak(Mutator):
    """Zero or corrupt one checksum field."""

    name = "checksum_break"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        info = pk.parse_frame(pkt.data)
        if info.truncated:
            return case
        spots = []
        layers = [info] + ([info.inner] if info.inner is not None else [])
        for layer in layers:
            if layer.eth_type == ETH_P_IP and layer.l3_len >= 20:
                spots.append(("IPv4 header checksum", layer.l3_off + 10, 2))
            if layer.l4_len <= 0:
                continue
            if layer.l4_proto == IPPROTO_TCP and layer.l4_len >= 20:
                spots.append(("TCP checksum", layer.l4_off + 16, 2))
            elif layer.l4_proto == IPPROTO_UDP:
                spots.append(("UDP checksum", layer.l4_off + 6, 2))
            elif layer.l4_proto == IPPROTO_SCTP:
                spots.append(("SCTP CRC", layer.l4_off + 8, 4))
            elif layer.l4_proto in (IPPROTO_ICMP, IPPROTO_ICMPV6):
                spots.append(("ICMP checksum", layer.l4_off + 2, 2))
        if not spots:
            return case
        name, off, width = ctx.rng.choice(spots)
        raw = ctx.rng.choice((b"\x00" * width, b"\xff" * width,
                              ctx.rng.randbytes(width)))
        new = write_bytes(pkt, off, raw, ctx)
        if new is None:
            return case
        return self.done(with_pkt(case, i, new), f"{name} = {raw.hex()}")


class PayloadPattern(Mutator):
    """Overwrite the payload with zeros, ones, a counter or noise."""

    name = "payload_pattern"
    weight = 0.7

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        start, end = header_len(pkt), pkt.pkt_len
        if end <= start:
            return case
        tag = tag_range(pkt)
        kind = ctx.rng.choice(("zero", "ff", "count", "random"))

        def pattern(lo: int, hi: int) -> bytes:
            n = hi - lo
            if kind == "zero":
                return b"\x00" * n
            if kind == "ff":
                return b"\xff" * n
            if kind == "count":
                return bytes((lo + k) & 0xFF for k in range(n))
            return ctx.rng.randbytes(n)

        ranges = [(start, end)]
        if tag is not None and tag[0] < end and tag[1] > start:
            ranges = [(start, min(tag[0], end)), (max(tag[1], start), end)]
        new = pkt
        for lo, hi in ranges:
            if hi > lo:
                res = write_bytes(new, lo, pattern(lo, hi), ctx)
                if res is not None:
                    new = res
        if new is pkt:
            return case
        return self.done(with_pkt(case, i, new), f"payload set to {kind}")


class ChunkDup(Mutator):
    """Duplicate a chunk of the payload in place."""

    name = "chunk_dup"
    weight = 0.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if not case.pkts:
            return case
        i, pkt = pick_pkt(case, ctx.rng)
        start, total = header_len(pkt), pkt.pkt_len
        if total - start < 8:
            return case
        pos = ctx.rng.randrange(start, total - 4)
        size = ctx.rng.randint(1, min(64, total - pos))
        if any(is_protected(pkt, pos + k, ctx) for k in range(size)):
            return case
        chunk = pkt.data[pos:pos + size]
        new = splice(pkt, pos, 0, chunk, ctx)
        if new is None:
            return case
        if pkt.tag_off is not None and pos <= pkt.tag_off:
            new = new.with_(tag_off=pkt.tag_off + size)
        return self.done(with_pkt(case, i, new),
                         f"{size} bytes duplicated at offset {pos}")


BYTES_MUTATORS = [BitFlip(), ByteSet(), FieldMutate(), HeaderLen(), Truncate(),
                  Extend(), ChecksumBreak(), PayloadPattern(), ChunkDup()]
