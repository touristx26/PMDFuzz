"""The generators return HwDesc objects that cover the intended edges."""

import random

import pytest

from pmdfuzz import proto as P
from pmdfuzz.model.pkt import HwDesc
from pmdfuzz.mock import cqe as C
from pmdfuzz.mock import gen

BUF = 2048
FIELD_LEVEL = ("flip_bit", "flip_field_bit", "boundary_field", "cross_inconsistency")


def _is_cqe(hw) -> bool:
    return isinstance(hw, HwDesc) and hw.kind == P.HwKind.CQE


def _len_of(hw, form: str) -> int:
    entry = C.unpack(hw.data, form)
    return entry.get("pkt_len" if form == C.FORM_SEPARATE else "length")


@pytest.mark.parametrize("form", C.FORMS)
def test_every_generator_returns_hwdesc(form):
    rng = random.Random(3)
    assert _is_cqe(gen.valid(form, rng))
    assert all(_is_cqe(h) for h in gen.random_valid(form, 8, rng))
    table = gen.boundary_table(form, BUF, rng)
    assert table and all(_is_cqe(h) for _name, h in table)
    assert all(_is_cqe(h) for h in gen.boundary(form, BUF, rng))
    assert all(_is_cqe(h) for h in gen.checksum_matrix(form))
    assert all(_is_cqe(h) for h in gen.not_done(form, 3))
    fill = gen.fill(32)
    assert isinstance(fill, HwDesc) and fill.kind == P.HwKind.FILL
    assert len(fill.data) == 32 and fill.data == b"\xa5" * 32


@pytest.mark.parametrize("form", C.FORMS)
def test_valid_entries_are_well_formed(form):
    rng = random.Random(4)
    for hw in gen.random_valid(form, 64, rng):
        entry = C.unpack(hw.data, form)
        assert len(hw.data) == entry.default_size()
        view = C.pmd_view(entry)
        assert view["pkt_len"] == _len_of(hw, form)
        assert view["pkt_len"] > 0
        # the ring forms are accepted because the owner bit is set
        assert view["done"] is (None if form == C.FORM_COMPACT else True)
        if form != C.FORM_SEPARATE:
            assert entry.get("cqe_type") == C.CQE_INTEGRATE


@pytest.mark.parametrize("form", C.FORMS)
def test_boundary_lengths_around_the_buffer(form):
    table = dict(gen.boundary_table(form, BUF, random.Random(1)))
    if form == C.FORM_COMPACT:
        # the integrated entry takes 16 or 8 bytes off the buffer
        assert _len_of(table["len_integrated16_exact"], form) == BUF - 16
        assert _len_of(table["len_integrated16_minus1"], form) == BUF - 17
        assert _len_of(table["len_integrated16_plus1"], form) == BUF - 15
        assert _len_of(table["len_integrated8_exact"], form) == BUF - 8
        assert _len_of(table["len_not_integrated_exact"], form) == BUF
        plus1 = table["len_integrated16_plus1"]
    else:
        assert _len_of(table["len_buf_exact"], form) == BUF
        assert _len_of(table["len_buf_minus1"], form) == BUF - 1
        assert _len_of(table["len_buf_plus1"], form) == BUF + 1
        plus1 = table["len_buf_plus1"]
    for length in (0, 1, 0xFFFF):
        assert _len_of(table[f"len_{length}"], form) == length
    # one byte over the buffer: a second segment with scatter, none without
    view = C.pmd_view(C.unpack(plus1.data, form), buf_len=BUF, scattered=True)
    assert view["nb_segs"] == 2
    assert view["data_len"] == view["rx_buf_len"]
    view = C.pmd_view(C.unpack(plus1.data, form), buf_len=BUF, scattered=False)
    assert view["nb_segs"] == 1 and view["data_len"] == view["pkt_len"]


@pytest.mark.parametrize("form", C.FORMS)
def test_boundary_scatter_lengths(form):
    table = dict(gen.boundary_table(form, BUF, random.Random(1)))
    for k in range(1, 5):
        for rest in (0, 1, BUF - 1):
            hw = table[f"scatter_{k}x_{rest}"]
            view = C.pmd_view(C.unpack(hw.data, form), buf_len=BUF, scattered=True)
            # the integrated entry leaves less room in the first buffer
            expected = C.segments_needed(k * BUF + rest, view["rx_buf_len"], True)
            assert view["nb_segs"] == expected
            assert expected >= k


@pytest.mark.parametrize("form", C.FORMS)
def test_boundary_lro_vlan_rss_and_owner(form):
    table = dict(gen.boundary_table(form, BUF, random.Random(1)))
    # LRO: tso_segsz = pkt_len / num_lro, zero when the count exceeds the length
    short = C.pmd_view(C.unpack(table["lro_255_short"].data, form))
    assert short["lro_num"] == 255 and short["tso_segsz"] == 0
    long_view = C.pmd_view(C.unpack(table["lro_3_long"].data, form))
    assert long_view["lro_num"] == 3 and long_view["tso_segsz"] == 0xFFFF // 3
    assert C.pmd_view(C.unpack(table["lro_0"].data, form))["lro_num"] == 0
    # VLAN: set and stripped, enabled with tag 0, disabled with a tag
    on = C.pmd_view(C.unpack(table["vlan_ffff"].data, form))
    assert on["vlan_tci"] == 0xFFFF and on["vlan_flags"] != 0
    assert C.pmd_view(C.unpack(table["vlan_fff"].data, form))["vlan_tci"] == 0x0FFF
    zero = C.pmd_view(C.unpack(table["vlan_en_tag0"].data, form))
    assert zero["vlan_tci"] == 0 and zero["vlan_flags"] == 0
    off = C.pmd_view(C.unpack(table["vlan_disabled_tag_set"].data, form))
    assert off["vlan_tci"] == 0 and off["vlan_flags"] == 0
    # owner bit: the ring forms look at it, the integrated form does not
    expected_clear = None if form == C.FORM_COMPACT else False
    assert C.pmd_view(C.unpack(table["owner_clear"].data, form))["done"] is expected_clear
    if form != C.FORM_COMPACT:
        assert C.pmd_view(C.unpack(table["owner_set"].data, form))["done"] is True
    for hw in gen.not_done(form, 4):
        assert C.pmd_view(C.unpack(hw.data, form))["done"] is expected_clear
    # RSS
    if form == C.FORM_SEPARATE:
        assert C.pmd_view(C.unpack(table["rss_type0_hashffffffff"].data, form))["rss_flag"] is False
        assert C.pmd_view(C.unpack(table["rss_type255_hash0"].data, form))["rss_hash"] == 0
    else:
        assert C.pmd_view(C.unpack(table["rss_hashffffffff"].data, form))["rss_hash"] == 0xFFFFFFFF


@pytest.mark.parametrize("form", C.FORMS)
def test_checksum_matrix_covers_every_status(form):
    entries = gen.checksum_matrix(form)
    if form == C.FORM_SEPARATE:
        # every combination of the ten documented bits, plus eight values
        # that use only undocumented bits
        assert len(entries) == (1 << len(C.CSUM_BITS)) + 8
        values = [C.unpack(h.data, form).get("csum_err") for h in entries]
        assert len(set(values)) == len(values)
        for combo in range(1 << len(C.CSUM_BITS)):
            err = 0
            for i, bit in enumerate(C.CSUM_BITS):
                if combo & (1 << i):
                    err |= bit
            assert err in values
        assert 0xFFFF in values
    else:
        assert len(entries) == 4
        assert {C.unpack(h.data, form).get("checksum_err") for h in entries} == {0, 1, 2, 3}


@pytest.mark.parametrize("form", C.FORMS)
def test_boundary_categories_present(form):
    names = [name for name, _hw in gen.boundary_table(form, BUF, random.Random(1))]
    for prefix in ("len_", "lro_", "scatter_", "vlan_", "csum_", "rss_", "owner_",
                   "ptype_", "truncated_", "oversized_"):
        assert any(n.startswith(prefix) for n in names), prefix
    assert "all_ones" in names and "random_words" in names and "lro_gt_len" in names
    if form == C.FORM_SEPARATE:
        for name in ("super_cqe", "lro_push", "lro_enter", "lro_intr", "flush",
                     "decry_pkt", "bp_en", "umbcast1", "umbcast3"):
            assert name in names
    else:
        for name in ("cqe8_vlan_set", "cqe8_lro_set", "not_integrated", "pkt_mc1",
                     "pkt_mc3", "ts_flag"):
            assert name in names


@pytest.mark.parametrize("form", C.FORMS)
def test_boundary_byte_counts_and_parseability(form):
    fields_bytes = 4 * C.NWORDS[form]
    table = gen.boundary_table(form, BUF, random.Random(1))
    for name, hw in table:
        if name.startswith("truncated_"):
            assert len(hw.data) < fields_bytes, name
        if name.startswith("oversized_"):
            assert len(hw.data) > fields_bytes, name
        # whatever the length, the entry parses and the PMD view works
        view = C.pmd_view(C.unpack(hw.data, form))
        assert 0 <= view["pkt_len"] <= 0xFFFF
        assert view["nb_segs"] >= 1
    assert "truncated_0" in dict(table)


def test_rx_buf_len_helper():
    assert gen.rx_buf_len(C.FORM_SEPARATE, 2048) == 2048
    assert gen.rx_buf_len(C.FORM_SEP_COMPACT, 2048) == 2048
    assert gen.rx_buf_len(C.FORM_COMPACT, 2048) == 2048 - 16
    assert gen.rx_buf_len(C.FORM_COMPACT, 2048, C.CQE_LEN_8BYTE) == 2048 - 8
    assert gen.rx_buf_len(C.FORM_COMPACT, 2048, C.CQE_LEN_16BYTE, C.CQE_SEPARATE) == 2048


def test_unknown_form_is_rejected():
    for call in (lambda: gen.valid("nope"),
                 lambda: gen.boundary("nope"),
                 lambda: gen.checksum_matrix("nope"),
                 lambda: gen.not_done("nope")):
        with pytest.raises(ValueError):
            call()
