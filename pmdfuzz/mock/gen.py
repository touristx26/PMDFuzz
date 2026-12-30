"""Completion entries to inject: well-formed ones and the interesting edges.

Every generator returns ``HwDesc`` objects (or lists of them): kind
``proto.HwKind.CQE`` carries one entry of the requested form, kind
``proto.HwKind.FILL`` a pattern for pre-filling receive buffers.
"""

from __future__ import annotations

import random

from .. import proto as P
from ..model.pkt import HwDesc
from . import cqe as C

#: buffer length the unit test gives its fake queue (test/test_hinic3_rx.c:178)
DEFAULT_BUF_LEN = 2048

_COMPACT_PKT_TYPES = (C.PKT_NULL, C.PKT_ROCEV2, C.PKT_TCPCOCO, C.PKT_TCP,
                      C.PKT_UDP, C.PKT_ICMP, C.PKT_IGMP, C.PKT_SCTP)
_RING_PKT_TYPES = (C.PKT_NULL, C.PKT_TCP, C.PKT_UDP, C.PKT_ICMP, C.PKT_IGMP,
                   C.PKT_SCTP, C.PKT_IPV4_FRAG, C.PKT_ESP_OVER_IP)
_FORMATS = (C.FMT_NO_ENC, C.FMT_NO_ENC, C.FMT_NO_ENC, C.FMT_VXLAN, C.FMT_GENEVE,
            C.FMT_GPE, C.FMT_IPIP, C.FMT_NVGRE)


def _check_form(form: str) -> str:
    if form not in C.FORMS:
        raise ValueError(f"unknown CQE form {form!r}; expected one of {C.FORMS}")
    return form


def _rng(rng) -> random.Random:
    return rng if rng is not None else random.Random()


def rx_buf_len(form: str, buf_len: int = DEFAULT_BUF_LEN, cqe_len: int = C.CQE_LEN_16BYTE,
               cqe_type: int = C.CQE_INTEGRATE) -> int:
    """The per-packet buffer limit the receive function uses for this entry."""
    if form != C.FORM_COMPACT or not cqe_type:
        return buf_len
    return buf_len - (C.COMPACT_SIZE_8 if cqe_len == C.CQE_LEN_8BYTE else C.COMPACT_SIZE_16)


def valid(form: str = C.FORM_SEPARATE, rng=None, **kw) -> HwDesc:
    """A well-formed entry for a plausible packet.

    Keyword arguments are passed to :func:`pmdfuzz.mock.cqe.build`; anything
    not given is drawn from ``rng``.
    """
    form = _check_form(form)
    rng = _rng(rng)
    kw.setdefault("pkt_len", rng.choice((60, 64, 128, 512, 1500)))
    kw.setdefault("done", True)
    kw.setdefault("csum", 0)
    if form == C.FORM_SEPARATE:
        kw.setdefault("pkt_type", rng.choice(_RING_PKT_TYPES))
        kw.setdefault("rss_type", rng.choice((1, 2, 4, 0x12, 0xFF)))
    else:
        kw.setdefault("pkt_type", rng.choice(_COMPACT_PKT_TYPES))
        kw.setdefault("cqe_len", C.CQE_LEN_16BYTE if rng.random() < 0.8 else C.CQE_LEN_8BYTE)
        kw.setdefault("cqe_type", C.CQE_INTEGRATE)
    kw.setdefault("ip_type", rng.choice((C.L3_IPV4, C.L3_IPV6)))
    kw.setdefault("pkt_format", rng.choice(_FORMATS))
    kw.setdefault("rss_hash", rng.getrandbits(32))
    if rng.random() < 0.3:
        kw.setdefault("vlan_tci", rng.randint(1, 0xFFF))
    return C.build(form, **kw).to_hwdesc()


def random_valid(form: str = C.FORM_SEPARATE, n: int = 16, rng=None) -> list:
    """``n`` well-formed entries."""
    rng = _rng(rng)
    return [valid(form, rng) for _ in range(n)]


def checksum_matrix(form: str = C.FORM_SEPARATE) -> list:
    """One entry per checksum status the hardware can report.

    Ring form: every combination of the ten documented error bits
    (hinic3_pmd_rx.h:204-215), plus the values that set only undocumented
    bits. Compact forms: the four codes of
    ``enum hinic3_compact_cqe_csum_err_type`` (hinic3_pmd_rx.h:217-222).
    """
    form = _check_form(form)
    out = []
    if form == C.FORM_SEPARATE:
        for combo in range(1 << len(C.CSUM_BITS)):
            err = 0
            for i, bit in enumerate(C.CSUM_BITS):
                if combo & (1 << i):
                    err |= bit
            out.append(C.build(form, 64, csum=err).to_hwdesc())
        for err in (0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0xFC00, 0xFFFF):
            out.append(C.build(form, 64, csum=err).to_hwdesc())
    else:
        for code in (C.CCSUM_NO_ERROR, C.CCSUM_L3_L4_ERROR, C.CCSUM_OTHER_ERROR,
                     C.CCSUM_HW_BYPASS_ERROR):
            out.append(C.build(form, 64, csum=code).to_hwdesc())
    return out


def boundary_table(form: str = C.FORM_SEPARATE, buf_len: int = DEFAULT_BUF_LEN,
                   rng=None) -> list:
    """Named edge entries: ``[(name, HwDesc), ...]``.

    The categories are the ones the receive functions branch on: the length
    against the RX buffer size, LRO, scatter, VLAN, checksum status, RSS, the
    owner bit, and entries whose byte count is not the expected one.
    """
    form = _check_form(form)
    rng = _rng(rng)
    # the ring layout is the full entry; both compact forms share their fields
    ring_layout = form == C.FORM_SEPARATE
    integrated = form == C.FORM_COMPACT
    out = []

    def add(name: str, cqe: C.Cqe, size: int | None = None):
        out.append((name, cqe.to_hwdesc(size)))

    def entry(pkt_len: int, **kw) -> C.Cqe:
        return C.build(form, pkt_len, **kw)

    # -- length against the RX buffer limit -----------------------------------
    if not integrated:
        limits = [("buf", buf_len)]
    else:
        limits = [("integrated16", rx_buf_len(form, buf_len, C.CQE_LEN_16BYTE, C.CQE_INTEGRATE)),
                  ("integrated8", rx_buf_len(form, buf_len, C.CQE_LEN_8BYTE, C.CQE_INTEGRATE)),
                  ("not_integrated", rx_buf_len(form, buf_len, C.CQE_LEN_16BYTE, C.CQE_SEPARATE))]
    for label, limit in limits:
        for delta in (-1, 0, 1):
            add(f"len_{label}_{'minus1' if delta < 0 else 'exact' if delta == 0 else 'plus1'}",
                entry(limit + delta))
    for length in (0, 1, 0xFFFF):
        add(f"len_{length}", entry(length))

    # -- LRO: tso_segsz = pkt_len / num_lro, including a zero quotient --------
    for num in (1, 2, 3, 255):
        add(f"lro_{num}_short", entry(64, lro_num=num))
        add(f"lro_{num}_long", entry(0xFFFF, lro_num=num))
    add("lro_0", entry(1500, lro_num=0))

    # -- scatter: the length decides how many ring slots are consumed ---------
    for k in range(1, 5):
        for rest in (0, 1, buf_len - 1):
            length = k * buf_len + rest
            if length <= 0xFFFF:
                add(f"scatter_{k}x_{rest}", entry(length))

    # -- VLAN: present, stripped, ignored -------------------------------------
    for tag in (1, 0x0FFF, 0x1000, 0x8100, 0xFFFF):
        add(f"vlan_{tag:x}", entry(64, vlan_tci=tag, vlan_en=True))
    add("vlan_en_tag0", entry(64, vlan_tci=0, vlan_en=True))
    add("vlan_disabled_tag_set", entry(64, vlan_tci=200, vlan_en=False))

    # -- checksum status ------------------------------------------------------
    for i, hw in enumerate(checksum_matrix(form)):
        out.append((f"csum_{i}", hw))

    # -- RSS ------------------------------------------------------------------
    if ring_layout:
        for rss_type in (0, 1, 0xFF):
            for hash_val in (0, 0xFFFFFFFF, 0x12345678):
                add(f"rss_type{rss_type}_hash{hash_val:x}",
                    entry(64, rss_type=rss_type, rss_hash=hash_val))
    else:
        for hash_val in (0, 0xFFFFFFFF, 0x12345678):
            add(f"rss_hash{hash_val:x}", entry(64, rss_hash=hash_val))

    # -- owner / phase bit ----------------------------------------------------
    add("owner_clear", entry(64, done=False))
    add("owner_set", entry(64, done=True))

    # -- ptype index outside the documented values ----------------------------
    if ring_layout:
        add("ptype_ip_type2", entry(64, ip_type=2))
        add("ptype_ip_type3", entry(64, ip_type=3))
        add("ptype_format8", entry(64, pkt_format=8))
        add("ptype_format15", entry(64, pkt_format=15))
        add("ptype_enc_l3", entry(64, enc_l3_type=1))
        add("ptype_reserved", entry(64, pkt_type=C.PKT_ERR_RSVD))
    else:
        add("ptype_sctp", entry(64, pkt_type=C.PKT_SCTP))
        add("ptype_format7", entry(64, pkt_format=C.FMT_IPIP))
        for name, field in (("pkt_mc1", "pkt_mc"), ("pkt_mc3", "pkt_mc"),
                            ("ts_flag", "ts_flag")):
            cqe = entry(64)
            cqe.set(field, cqe.get(field) | (1 if name != "pkt_mc3" else 3))
            add(name, cqe)

    # -- compact-only combinations of cqe_len / cqe_type ----------------------
    if not ring_layout:
        add("cqe8_vlan_set", entry(64, cqe_len=C.CQE_LEN_8BYTE, vlan_tci=200, vlan_en=True,
                                   lro_num=4))
        add("cqe8_lro_set", entry(1500, cqe_len=C.CQE_LEN_8BYTE, lro_num=8))
        add("not_integrated", entry(64, cqe_type=C.CQE_SEPARATE))
        add("not_integrated_len_buf", entry(buf_len, cqe_type=C.CQE_SEPARATE))
        add("not_integrated_len_buf_plus1", entry(buf_len + 1, cqe_type=C.CQE_SEPARATE))
    else:
        for name, field in (("lro_push", "lro_push"), ("lro_enter", "lro_enter"),
                            ("lro_intr", "lro_intr"), ("flush", "flush"),
                            ("decry_pkt", "decry_pkt"), ("bp_en", "bp_en")):
            cqe = entry(64)
            cqe.set(field, 1)
            add(name, cqe)
        add("super_cqe", entry(64).set("super_cqe_en", 1).set("pkt_num", 0x1F)
            .set("pkt_last_len", 0x1FFF).set("pkt_first_len", 0x1FFF))
        for name, field in (("umbcast1", "pkt_umbcast"), ("umbcast3", "pkt_umbcast")):
            cqe = entry(64)
            cqe.set(field, 1 if name == "umbcast1" else 3)
            add(name, cqe)

    # -- cross-field inconsistencies ------------------------------------------
    add("lro_gt_len", entry(10, lro_num=255))
    add("all_ones", C.Cqe(form, [0xFFFFFFFF] * C.NWORDS[form]))
    add("random_words", C.Cqe(form, [rng.getrandbits(32) for _ in range(C.NWORDS[form])]))

    # -- byte count: truncated and oversized entries --------------------------
    base = entry(128, vlan_tci=200, rss_hash=0xA5A5A5A5, lro_num=2)
    fields_bytes = 4 * C.NWORDS[form]
    for size in (0, 4, 8, 12, fields_bytes - 4, fields_bytes - 1):
        if 0 <= size < fields_bytes:
            add(f"truncated_{size}", base, size)
    for size in (fields_bytes + 1, C.SEPARATE_SLOT_SIZE + 1, 96, 128):
        add(f"oversized_{size}", base, size)
    return out


def boundary(form: str = C.FORM_SEPARATE, buf_len: int = DEFAULT_BUF_LEN,
             rng=None) -> list:
    """The edge entries of :func:`boundary_table`, without their names."""
    return [hw for _name, hw in boundary_table(form, buf_len, rng)]


def fill(length: int = 64, byte: int = 0xA5) -> HwDesc:
    """A pattern for pre-filling receive buffers (kind ``FILL``)."""
    return HwDesc(kind=P.HwKind.FILL, data=bytes([byte & 0xFF]) * length)


def not_done(form: str = C.FORM_SEPARATE, n: int = 1) -> list:
    """``n`` entries whose owner bit is clear: the PMD must see an empty ring."""
    return [C.build(form, 0, done=False).to_hwdesc() for _ in range(n)]
