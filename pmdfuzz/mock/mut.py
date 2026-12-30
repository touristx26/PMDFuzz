"""Mutators for completion entries: whole fields, single bits, raw bytes.

Every public function takes an ``HwDesc`` (kind ``CQE``) and returns a new
``HwDesc``; nothing is modified in place. The field-level mutators keep the
byte count of the entry they were given, so a truncated entry stays
truncated.
"""

from __future__ import annotations

import random

from .. import proto as P
from ..model.pkt import HwDesc
from . import cqe as C

__all__ = [
    "flip_bit", "flip_field_bit", "boundary_field", "cross_inconsistency",
    "raw_flip", "raw_truncate", "raw_extend", "mutate_fields", "mutate_raw",
    "mutate", "MUTATORS",
]

MUTATORS = ("flip_bit", "flip_field_bit", "boundary_field", "cross_inconsistency",
            "raw_flip", "raw_truncate", "raw_extend")


def _rng(rng) -> random.Random:
    return rng if rng is not None else random.Random()


def _require(hw: HwDesc) -> None:
    if hw.kind != P.HwKind.CQE:
        raise ValueError(f"HwDesc kind {hw.kind} is not a completion entry")


def _bit_fields(form: str):
    """Fields narrower than a dword: the ones a single bit flip makes sense on."""
    return tuple(f for f in C.FIELDS[form] if f.width < 32)


# ---- field level ---------------------------------------------------------------

def _flip_bit(cqe: C.Cqe, rng: random.Random) -> C.Cqe:
    out = cqe.copy()
    word = rng.randrange(len(out.words))
    out.words[word] ^= 1 << rng.randrange(32)
    return out


def _flip_field_bit(cqe: C.Cqe, rng: random.Random) -> C.Cqe:
    out = cqe.copy()
    fields = _bit_fields(out.form)
    f = fields[rng.randrange(len(fields))]
    bit = 1 << rng.randrange(f.width)
    out.words[f.word] ^= bit << f.shift
    return out


def _boundary_field(cqe: C.Cqe, rng: random.Random) -> C.Cqe:
    out = cqe.copy()
    fields = C.FIELDS[out.form]
    f = fields[rng.randrange(len(fields))]
    value = rng.choice((0, 1, f.mask, max(f.mask - 1, 0), 1 << (f.width - 1)))
    return out.set(f.name, value)


def _separate_inconsistencies():
    def owner_clear(c):
        return c.set("rxdone", 0)

    def lro_gt_len(c):
        return c.set("num_lro", 255).set("pkt_len", 10)

    def vlan_en_tag0(c):
        return c.set("vlan_en", 1).set("vlan", 0)

    def vlan_off_tag_set(c):
        return c.set("vlan_en", 0).set("vlan", 0xFFFF)

    def rss_off_hash_set(c):
        return c.set("rss_type", 0).set("hash_val", 0xFFFFFFFF)

    def done_zero_len(c):
        return c.set("rxdone", 1).set("pkt_len", 0)

    def bypass_with_others(c):
        return c.set("csum_err", C.CSUM_HW_CHECK_NONE | C.CSUM_IP_ERR | C.CSUM_TCP_ERR)

    def l3_l4_with_ip(c):
        return c.set("csum_err", C.CSUM_L3_L4_ERR | C.CSUM_IP_ERR)

    def ptype_ip3(c):
        return c.set("ip_type", 3)

    return (owner_clear, lro_gt_len, vlan_en_tag0, vlan_off_tag_set,
            rss_off_hash_set, done_zero_len, bypass_with_others, l3_l4_with_ip,
            ptype_ip3)


def _compact_inconsistencies():
    def cqe8_with_dw2(c):
        # the VLAN and LRO fields of dw2 are only read for a 16-byte entry
        return c.set("cqe_len", C.CQE_LEN_8BYTE).set("vlan", 200).set("num_lro", 4)

    def not_integrated(c):
        # changes rx_buf_len and the data_off adjustment in the integrated path
        return c.set("cqe_type", C.CQE_SEPARATE)

    def rx_down_clear(c):
        # unread by the scalar integrated path, read by the separate compact one
        return c.set("rx_down", 0)

    def max_len(c):
        return c.set("length", 0xFFFF)

    def bypass(c):
        return c.set("checksum_err", C.CCSUM_HW_BYPASS_ERROR)

    def sctp_v6(c):
        return c.set("pkt_types", C.PKT_SCTP).set("ip_type", C.L3_IPV6)

    def vlan_en_tag0(c):
        return c.set("vlan_offload", 1).set("vlan", 0)

    def lro_gt_len(c):
        return c.set("num_lro", 255).set("length", 10)

    return (cqe8_with_dw2, not_integrated, rx_down_clear, max_len, bypass,
            sctp_v6, vlan_en_tag0, lro_gt_len)


def _cross_inconsistency(cqe: C.Cqe, rng: random.Random) -> C.Cqe:
    table = (_separate_inconsistencies() if cqe.form == C.FORM_SEPARATE
             else _compact_inconsistencies())
    return table[rng.randrange(len(table))](cqe.copy())


_FIELD_MUTATORS = (_flip_bit, _flip_field_bit, _boundary_field, _cross_inconsistency)


def _apply_fields(hw: HwDesc, form: str, fn, rng: random.Random) -> HwDesc:
    _require(hw)
    cqe = C.unpack(hw.data, form)
    out = fn(cqe, rng)
    return HwDesc(kind=P.HwKind.CQE, data=out.pack(), flags=hw.flags)


def flip_bit(hw: HwDesc, form: str, rng=None) -> HwDesc:
    """Flip one bit anywhere in the entry."""
    return _apply_fields(hw, form, _flip_bit, _rng(rng))


def flip_field_bit(hw: HwDesc, form: str, rng=None) -> HwDesc:
    """Flip one bit inside a named bit field."""
    return _apply_fields(hw, form, _flip_field_bit, _rng(rng))


def boundary_field(hw: HwDesc, form: str, rng=None) -> HwDesc:
    """Set a random field to 0, 1, its maximum or one below it."""
    return _apply_fields(hw, form, _boundary_field, _rng(rng))


def cross_inconsistency(hw: HwDesc, form: str, rng=None) -> HwDesc:
    """Make two fields of the entry contradict each other."""
    return _apply_fields(hw, form, _cross_inconsistency, _rng(rng))


# ---- raw bytes -----------------------------------------------------------------

def raw_flip(hw: HwDesc, rng=None) -> HwDesc:
    """Flip one bit of the raw bytes."""
    _require(hw)
    rng = _rng(rng)
    data = bytearray(hw.data)
    if data:
        data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
    return HwDesc(kind=P.HwKind.CQE, data=bytes(data), flags=hw.flags)


def raw_truncate(hw: HwDesc, rng=None) -> HwDesc:
    """Cut the entry short at a random byte."""
    _require(hw)
    rng = _rng(rng)
    n = rng.randrange(len(hw.data) + 1)
    return HwDesc(kind=P.HwKind.CQE, data=hw.data[:n], flags=hw.flags)


def raw_extend(hw: HwDesc, rng=None, n: int | None = None) -> HwDesc:
    """Append 1..64 random bytes after the entry."""
    _require(hw)
    rng = _rng(rng)
    extra = rng.randint(1, 64) if n is None else n
    tail = bytes(rng.getrandbits(8) for _ in range(extra))
    return HwDesc(kind=P.HwKind.CQE, data=hw.data + tail, flags=hw.flags)


# ---- combinations --------------------------------------------------------------

def mutate_fields(hw: HwDesc, form: str, rng=None, k: int = 1) -> HwDesc:
    """Apply ``k`` field-level mutations in sequence."""
    rng = _rng(rng)
    out = hw
    for _ in range(max(k, 0)):
        fn = _FIELD_MUTATORS[rng.randrange(len(_FIELD_MUTATORS))]
        out = _apply_fields(out, form, fn, rng)
    return out


def mutate_raw(hw: HwDesc, rng=None, k: int = 1) -> HwDesc:
    """Apply ``k`` raw-byte mutations in sequence."""
    rng = _rng(rng)
    out = hw
    for _ in range(max(k, 0)):
        name = ("raw_flip", "raw_truncate", "raw_extend")[rng.randrange(3)]
        out = globals()[name](out, rng)
    return out


def mutate(hw: HwDesc, form: str, rng=None, k: int | None = None) -> HwDesc:
    """Mix of field-level and raw mutations; ``k`` defaults to 1..3."""
    rng = _rng(rng)
    if k is None:
        k = rng.randint(1, 3)
    out = hw
    for _ in range(max(k, 0)):
        if rng.random() < 0.7:
            out = mutate_fields(out, form, rng)
        else:
            out = mutate_raw(out, rng)
    return out
