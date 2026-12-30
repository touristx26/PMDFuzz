"""The mutators take and return HwDesc objects and leave the input alone."""

import random

import pytest

from pmdfuzz import proto as P
from pmdfuzz.model.pkt import HwDesc
from pmdfuzz.mock import cqe as C
from pmdfuzz.mock import gen, mut

FIELD_LEVEL = ("flip_bit", "flip_field_bit", "boundary_field", "cross_inconsistency")
RAW_LEVEL = ("raw_flip", "raw_truncate", "raw_extend")


def _is_cqe(hw) -> bool:
    return isinstance(hw, HwDesc) and hw.kind == P.HwKind.CQE


def _call(name: str, hw: HwDesc, form: str, rng):
    fn = getattr(mut, name)
    return fn(hw, form, rng) if name in FIELD_LEVEL else fn(hw, rng)


@pytest.mark.parametrize("form", C.FORMS)
def test_every_mutator_returns_hwdesc(form):
    rng = random.Random(5)
    base = gen.valid(form, rng)
    original = base.data
    assert set(mut.MUTATORS) == set(FIELD_LEVEL + RAW_LEVEL)
    for name in mut.MUTATORS:
        out = _call(name, base, form, rng)
        assert _is_cqe(out), name
        assert out.flags == base.flags
    assert _is_cqe(mut.mutate_fields(base, form, rng, 3))
    assert _is_cqe(mut.mutate_raw(base, rng, 3))
    assert _is_cqe(mut.mutate(base, form, rng))
    assert _is_cqe(mut.mutate(base, form, rng, 0))
    # nothing was modified in place
    assert base.data == original


@pytest.mark.parametrize("form", C.FORMS)
def test_field_mutators_keep_the_byte_count(form):
    rng = random.Random(6)
    full = gen.valid(form, rng)
    fields_bytes = 4 * C.NWORDS[form]
    for size in (len(full.data), fields_bytes - 4, 4, 0):
        base = HwDesc(kind=P.HwKind.CQE, data=full.data[:size])
        for name in FIELD_LEVEL:
            out = _call(name, base, form, rng)
            assert len(out.data) == size, (name, size)


@pytest.mark.parametrize("form", C.FORMS)
def test_mutators_change_the_entry(form):
    rng = random.Random(7)
    base = gen.valid(form, rng)
    for name in FIELD_LEVEL:
        outputs = [_call(name, base, form, rng).data for _ in range(50)]
        assert all(len(o) == len(base.data) for o in outputs)
        assert any(o != base.data for o in outputs), name
    # a bit flip always changes exactly one bit
    for _ in range(20):
        out = mut.flip_bit(base, form, rng).data
        diff = bytes(a ^ b for a, b in zip(out, base.data))
        assert sum(bin(d).count("1") for d in diff) == 1


def test_raw_mutators():
    rng = random.Random(8)
    base = HwDesc(kind=P.HwKind.CQE, data=b"\x01" * 16)
    flipped = mut.raw_flip(base, rng)
    diff = bytes(a ^ b for a, b in zip(flipped.data, base.data))
    assert sum(bin(d).count("1") for d in diff) == 1
    assert len(mut.raw_truncate(base, rng).data) <= 16
    assert len(mut.raw_extend(base, rng).data) > 16
    assert len(mut.raw_extend(base, rng, 7).data) == 23
    # degenerate inputs do not raise
    empty = HwDesc(kind=P.HwKind.CQE, data=b"")
    assert mut.raw_flip(empty, rng).data == b""
    assert mut.raw_truncate(empty, rng).data == b""
    assert len(mut.raw_extend(empty, rng).data) > 0


@pytest.mark.parametrize("form", C.FORMS)
def test_mutate_is_reproducible_from_its_seed(form):
    base = gen.valid(form, random.Random(9))
    a = mut.mutate(base, form, random.Random(21))
    b = mut.mutate(base, form, random.Random(21))
    assert a.data == b.data
    # k = 0 is the identity
    assert mut.mutate(base, form, random.Random(21), 0).data == base.data
    assert mut.mutate_fields(base, form, random.Random(21), 0).data == base.data
    assert mut.mutate_raw(base, random.Random(21), 0).data == base.data


def test_cross_inconsistencies_reach_the_documented_states():
    rng = random.Random(10)
    ring = gen.valid(C.FORM_SEPARATE, rng)
    seen = [C.unpack(mut.cross_inconsistency(ring, C.FORM_SEPARATE,
                                             random.Random(s)).data, C.FORM_SEPARATE)
            for s in range(300)]
    assert any(e.get("rxdone") == 0 for e in seen)
    assert any(e.get("num_lro") == 255 and e.get("pkt_len") == 10 for e in seen)
    assert any(e.get("vlan_en") == 1 and e.get("vlan") == 0 for e in seen)
    assert any(e.get("vlan_en") == 0 and e.get("vlan") == 0xFFFF for e in seen)
    assert any(e.get("rss_type") == 0 and e.get("hash_val") == 0xFFFFFFFF for e in seen)
    assert any(e.get("rxdone") == 1 and e.get("pkt_len") == 0 for e in seen)
    assert any(e.get("csum_err") == C.CSUM_HW_CHECK_NONE | C.CSUM_IP_ERR |
               C.CSUM_TCP_ERR for e in seen)
    assert any(e.get("csum_err") == C.CSUM_L3_L4_ERR | C.CSUM_IP_ERR for e in seen)
    assert any(e.get("ip_type") == 3 for e in seen)
    # every result still parses and views
    for entry in seen:
        assert C.pmd_view(entry)["pkt_len"] <= 0xFFFF

    compact = gen.valid(C.FORM_COMPACT, rng)
    seen = [C.unpack(mut.cross_inconsistency(compact, C.FORM_COMPACT,
                                             random.Random(s)).data, C.FORM_COMPACT)
            for s in range(300)]
    assert any(e.get("cqe_len") == C.CQE_LEN_8BYTE and e.get("vlan") == 200 and
               e.get("num_lro") == 4 for e in seen)
    assert any(e.get("cqe_type") == C.CQE_SEPARATE for e in seen)
    assert any(e.get("rx_down") == 0 for e in seen)
    assert any(e.get("length") == 0xFFFF for e in seen)
    assert any(e.get("checksum_err") == C.CCSUM_HW_BYPASS_ERROR for e in seen)
    assert any(e.get("pkt_types") == C.PKT_SCTP and e.get("ip_type") == C.L3_IPV6
               for e in seen)
    assert any(e.get("vlan_offload") == 1 and e.get("vlan") == 0 for e in seen)
    assert any(e.get("num_lro") == 255 and e.get("length") == 10 for e in seen)


def test_mutators_reject_other_descriptor_kinds():
    fill = gen.fill()
    with pytest.raises(ValueError):
        mut.flip_bit(fill, C.FORM_SEPARATE, None)
    with pytest.raises(ValueError):
        mut.raw_flip(fill, None)
    with pytest.raises(ValueError):
        mut.mutate_fields(fill, C.FORM_COMPACT, None)
