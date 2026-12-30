"""Layout, codec and PMD-view tests for pmdfuzz.mock.cqe."""

import os
import random
import re

import pytest

from pmdfuzz import proto as P
from pmdfuzz.abi.dpdk_24_11 import MBUF_F_RX
from pmdfuzz.mock import cqe as C

def _find_rx_header():
    """The driver's RX header, when a clone of the PMD is around.

    PMDFUZZ_HINIC3_SRC points at the repository root; otherwise the usual
    scratch locations are tried. The tests that need it are skipped when it
    is not there.
    """
    roots = [os.environ.get("PMDFUZZ_HINIC3_SRC"), "/tmp/pmdfuzz-dpdk-src/dpdk"]
    temp = os.environ.get("TEMP") or os.environ.get("TMP")
    if temp:
        roots.append(os.path.join(temp, "pmdfuzz-dpdk-src", "dpdk"))
    for root in roots:
        if not root:
            continue
        path = os.path.join(root, "hinic3", "hinic3_pmd_rx.h")
        if os.path.exists(path):
            return path
    return os.path.join("hinic3", "hinic3_pmd_rx.h")


RX_H = _find_rx_header()

# The tables the driver header defines, transcribed by hand. The
# test_layout_matches_header test re-derives them from the header itself when
# the hinic3 source is available.
SEPARATE_BITS = {   # name: (dword, shift, width)
    "csum_err": (0, 0, 16), "num_lro": (0, 16, 8), "lro_push": (0, 25, 1),
    "lro_enter": (0, 26, 1), "lro_intr": (0, 27, 1), "flush": (0, 28, 1),
    "decry_pkt": (0, 29, 1), "bp_en": (0, 30, 1), "rxdone": (0, 31, 1),
    "vlan": (1, 0, 16), "pkt_len": (1, 16, 16),
    "ptype_offload": (2, 0, 12), "pkt_type": (2, 0, 5), "ip_type": (2, 5, 2),
    "enc_l3_type": (2, 7, 1), "pkt_format": (2, 8, 4), "pkt_umbcast": (2, 19, 2),
    "vlan_en": (2, 21, 1), "rss_type": (2, 24, 8),
    "hash_val": (3, 0, 32), "mark_id_0": (4, 0, 32), "mark_id_1": (5, 0, 32),
    "mark_id_2": (6, 0, 32), "pkt_info": (7, 0, 32),
    "super_cqe_en": (7, 0, 1), "pkt_num": (7, 1, 5), "pkt_last_len": (7, 6, 13),
    "pkt_first_len": (7, 19, 13),
}
COMPACT_BITS = {
    "length": (0, 0, 16), "ptype_index": (0, 16, 12), "pkt_types": (0, 16, 3),
    "checksum_err": (0, 19, 2), "pkt_mc": (0, 21, 2), "cqe_len": (0, 23, 1),
    "ip_type": (0, 24, 1), "pkt_fmt": (0, 25, 3), "vlan_offload": (0, 28, 1),
    "ts_flag": (0, 29, 1), "cqe_type": (0, 30, 1), "rx_down": (0, 31, 1),
    "rss_hash_value": (1, 0, 32), "vlan": (2, 8, 16), "num_lro": (2, 24, 8),
}

# header macro group -> (dword, {header field name: our field name})
HEADER_GROUPS = {
    "RQ_CQE_STATUS": (0, {"CSUM_ERR": "csum_err", "NUM_LRO": "num_lro",
                          "LRO_PUSH": "lro_push", "LRO_ENTER": "lro_enter",
                          "LRO_INTR": "lro_intr", "BP_EN": "bp_en",
                          "RXDONE": "rxdone", "DECRY_PKT": "decry_pkt",
                          "FLUSH": "flush"}),
    "RQ_CQE_SGE": (1, {"VLAN": "vlan", "LEN": "pkt_len"}),
    "RQ_CQE_OFFOLAD_TYPE": (2, {"PTYPE_OFFLOAD": "ptype_offload",
                                "PKT_TYPE": "pkt_type", "IP_TYPE": "ip_type",
                                "ENC_L3_TYPE": "enc_l3_type",
                                "PKT_FORMAT": "pkt_format",
                                "PKT_UMBCAST": "pkt_umbcast",
                                "VLAN_EN": "vlan_en", "RSS_TYPE": "rss_type"}),
    # RQ_CQE_SUPER_CQE_EN_* has no PKT_ infix; it is checked on its own
    "RQ_CQE_PKT": (7, {"NUM": "pkt_num", "LAST_LEN": "pkt_last_len",
                       "FIRST_LEN": "pkt_first_len"}),
    "RQ_COMPACT_CQE_STATUS": (0, {"RXDONE": "rx_down", "CQE_TYPE": "cqe_type",
                                  "TS_FLAG": "ts_flag", "VLAN_EN": "vlan_offload",
                                  "PKT_FORMAT": "pkt_fmt", "IP_TYPE": "ip_type",
                                  "CQE_LEN": "cqe_len", "PKT_MC": "pkt_mc",
                                  "CSUM_ERR": "checksum_err",
                                  "PKT_TYPE": "pkt_types", "PTYPE": "ptype_index",
                                  "PKT_LEN": "length"}),
    "RQ_COMPACT_CQE_OFFLOAD": (2, {"NUM_LRO": "num_lro", "VLAN": "vlan"}),
}


def _table(fields):
    return {f.name: (f.word, f.shift, f.width) for f in fields}


# ---- sizes and offsets ---------------------------------------------------------

def test_sizes_follow_the_structs():
    # struct hinic3_rq_cqe is eight u32 in declaration order
    # (hinic3_pmd_rx.h:390-400): 8 * 4 = 32 bytes of fields.
    assert C.SEPARATE_FIELDS_SIZE == 8 * 4 == 32
    # __rte_cache_aligned rounds sizeof up to one 64-byte cache line.
    assert C.SEPARATE_SLOT_SIZE == 64
    # struct hinic3_rx_compact_cqe: dw0 + rss_hash_value + dw2
    # (hinic3_pmd_rx.h:560-581).
    assert C.COMPACT_STRUCT_SIZE == 3 * 4 == 12
    # hardware lengths of the integrated entry (hinic3_pmd_rx.h:199-200)
    assert (C.COMPACT_SIZE_16, C.COMPACT_SIZE_8) == (16, 8)
    assert C.NWORDS == {C.FORM_SEPARATE: 8, C.FORM_COMPACT: 3,
                        C.FORM_SEP_COMPACT: 8}


def test_separate_bit_positions():
    assert _table(C.SEPARATE_FIELDS) == SEPARATE_BITS
    # dword offsets are 4 bytes apart, in declaration order
    assert [f.byte_offset for f in C.SEPARATE_FIELDS if f.width == 32] == \
        [12, 16, 20, 24, 28]
    # the status dword is fully described: 16 + 8 + 7 single bits + bit 24
    covered = 0
    for f in C.SEPARATE_FIELDS:
        if f.word == 0:
            covered |= f.mask << f.shift
    assert covered == 0xFFFFFFFF & ~(1 << 24)


def test_compact_bit_positions():
    assert _table(C.COMPACT_FIELDS) == COMPACT_BITS
    # the bitfields fill dw0 completely, from the least significant bit
    covered = 0
    for f in C.COMPACT_FIELDS:
        if f.word == 0 and f.name != "ptype_index":
            covered |= f.mask << f.shift
    assert covered == 0xFFFFFFFF
    # dw2: VLAN in bits 8-23, NUM_LRO in bits 24-31
    assert C.COMPACT_FIELDS[-2].byte_offset == 8


def test_fields_read_by_each_function():
    assert set(C.fields_read(C.FORM_SEPARATE)) == {
        "csum_err", "num_lro", "rxdone", "vlan", "pkt_len", "ptype_offload",
        "pkt_type", "ip_type", "enc_l3_type", "pkt_format", "vlan_en",
        "rss_type", "hash_val"}
    assert set(C.fields_read(C.FORM_COMPACT)) == {
        "length", "ptype_index", "pkt_types", "checksum_err", "cqe_len",
        "ip_type", "pkt_fmt", "vlan_offload", "cqe_type", "rss_hash_value",
        "vlan", "num_lro"}
    # the separate compact function reads the owner bit, the integrated one
    # does not; cqe_type is the other way round
    assert "rx_down" in C.fields_read(C.FORM_SEP_COMPACT)
    assert "cqe_type" not in C.fields_read(C.FORM_SEP_COMPACT)
    assert "cqe_type" in C.fields_read(C.FORM_COMPACT)
    assert "rx_down" not in C.fields_read(C.FORM_COMPACT)


# ---- against the driver header ---------------------------------------------------

@pytest.mark.skipif(not os.path.exists(RX_H), reason="hinic3 source not available")
def test_layout_matches_header_defines():
    with open(RX_H, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    # "vlan", "num_lro", "ip_type" exist in both layouts: look each group
    # up in the table of its own form
    tables = {"separate": {f.name: f for f in C.SEPARATE_FIELDS},
              "compact": {f.name: f for f in C.COMPACT_FIELDS}}
    for prefix, (word, mapping) in HEADER_GROUPS.items():
        by_name = tables["compact" if prefix.startswith("RQ_COMPACT_CQE") else "separate"]
        shifts = {m.group(1): int(m.group(2)) for m in re.finditer(
            rf"#define\s+{prefix}_(\w+)_SHIFT\s+(\d+)", text)}
        masks = {m.group(1): int(m.group(2).rstrip("Uu"), 0) for m in re.finditer(
            rf"#define\s+{prefix}_(\w+)_MASK\s+(0[xX][0-9a-fA-F]+[Uu]?|\d+[Uu]?)", text)}
        assert set(shifts) == set(mapping), f"{prefix}: unmodelled field"
        assert set(masks) == set(mapping), f"{prefix}: mask without shift"
        for header_name, ours in mapping.items():
            f = by_name[ours]
            assert (f.word, f.shift) == (word, shifts[header_name]), \
                f"{prefix}_{header_name}: shift"
            assert f.width == masks[header_name].bit_length(), \
                f"{prefix}_{header_name}: width"
    # RQ_CQE_SUPER_CQE_EN_SHIFT 0 / _MASK 0x1 (hinic3_pmd_rx.h:113, :118)
    assert re.search(r"#define\s+RQ_CQE_SUPER_CQE_EN_SHIFT\s+0\b", text)
    assert re.search(r"#define\s+RQ_CQE_SUPER_CQE_EN_MASK\s+0x1\b", text)
    super_cqe = {f.name: f for f in C.SEPARATE_FIELDS}["super_cqe_en"]
    assert (super_cqe.word, super_cqe.shift, super_cqe.width) == (7, 0, 1)


@pytest.mark.skipif(not os.path.exists(RX_H), reason="hinic3 source not available")
def test_struct_member_order_matches_header():
    with open(RX_H, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    body = re.search(r"struct hinic3_rq_cqe \{(.*?)\}", text, re.S).group(1)
    members = re.findall(r"u32\s+(\w+);", body)
    assert members == ["status", "vlan_len", "offload_type", "hash_val",
                       "mark_id_0", "mark_id_1", "mark_id_2", "pkt_info"]
    # dword 0 = status, 1 = vlan_len, 2 = offload_type, 3 = hash_val
    assert (C.SEPARATE_FIELDS[0].word, C.SEPARATE_FIELDS[0].name) == (0, "csum_err")
    assert (C.SEPARATE_FIELDS[9].word, C.SEPARATE_FIELDS[9].name) == (1, "vlan")
    assert (C.SEPARATE_FIELDS[11].word, C.SEPARATE_FIELDS[11].name) == (2, "ptype_offload")
    assert (C.SEPARATE_FIELDS[19].word, C.SEPARATE_FIELDS[19].name) == (3, "hash_val")
    body = re.search(r"struct hinic3_rx_compact_cqe \{(.*?)\n\};", text, re.S).group(1)
    assert re.findall(r"u32\s+(\w+);", body) == ["dw0", "rss_hash_value", "dw2"]


@pytest.mark.skipif(not os.path.exists(RX_H), reason="hinic3 source not available")
def test_constants_match_header():
    with open(RX_H, encoding="utf-8", errors="replace") as fh:
        text = fh.read()

    def value(name):
        m = re.search(rf"#define\s+{name}\s+(0[xX][0-9a-fA-F]+|\d+)", text)
        return int(m.group(1), 0) if m else None

    assert value("HINIC3_RQ_CQE_SEPARATE") == C.CQE_SEPARATE == 0
    assert value("HINIC3_RQ_CQE_INTEGRATE") == C.CQE_INTEGRATE == 1
    assert value("HINIC3_RQ_COMPACT_CQE_16BYTE") == C.CQE_LEN_16BYTE == 0
    assert value("HINIC3_RQ_COMPACT_CQE_8BYTE") == C.CQE_LEN_8BYTE == 1
    assert value("HINIC3_CQE_LEN") == C.SEPARATE_FIELDS_SIZE == 32
    assert value("HINIC3_DEFAULT_RX_CSUM_OFFLOAD") == C.DEFAULT_RX_CSUM_OFFLOAD
    assert value("HINIC3_L4_PYTPE_SHIFT") == C.INNER_L4_SHIFT == 16
    bits = {m.group(1): int(m.group(2)) for m in re.finditer(
        r"#define\s+HINIC3_RX_CSUM_(\w+)\s+BIT\((\d+)\)", text)}
    ours = {"IP_CSUM_ERR": C.CSUM_IP_ERR, "TCP_CSUM_ERR": C.CSUM_TCP_ERR,
            "UDP_CSUM_ERR": C.CSUM_UDP_ERR, "IGMP_CSUM_ERR": C.CSUM_IGMP_ERR,
            "ICMPv4_CSUM_ERR": C.CSUM_ICMPV4_ERR,
            "ICMPv6_CSUM_ERR": C.CSUM_ICMPV6_ERR, "SCTP_CRC_ERR": C.CSUM_SCTP_ERR,
            "HW_CHECK_NONE": C.CSUM_HW_CHECK_NONE,
            "IPSU_OTHER_ERR": C.CSUM_IPSU_OTHER_ERR, "L3_L4_ERR": C.CSUM_L3_L4_ERR}
    assert bits == {k: v.bit_length() - 1 for k, v in ours.items()}
    # the IPSU enums are plain sequences starting at 0
    for enum, ours_list in (
            ("IPSU_PKT_TYPE_L45FINAL_E",
             [C.PKT_NULL, C.PKT_ROCEV2, C.PKT_TCPCOCO, C.PKT_TCP, C.PKT_UDP,
              C.PKT_ICMP, C.PKT_IGMP, C.PKT_SCTP, C.PKT_DHCP, C.PKT_IPV4_FRAG,
              C.PKT_IPV6_MC, C.PKT_1588, C.PKT_AH_OVER_IP, C.PKT_ESP_OVER_IP,
              C.PKT_NATT, C.PKT_AH_OVER_VXLAN_GPE, C.PKT_ESP_OVER_VXLAN_GPE,
              C.PKT_TSO, C.PKT_UFO, C.PKT_INT, C.PKT_IOAM, C.PKT_VXLAN_GPE,
              C.PKT_GENEVE, C.PKT_NSH_OVER_GENEVE, C.PKT_NSH_OVER_VXLAN_GPE,
              C.PKT_ESP_OVER_GENEVE, C.PKT_PPOP_OVER_GENEVE, C.PKT_OSPF,
              C.PKT_VRRP, C.PKT_BGP, C.PKT_GRE, C.PKT_ERR_RSVD]),
            ("IPSU_METADATA_L3_TP_E", [C.L3_IPV4, C.L3_IPV6]),
            ("IPSU_METADATA_FMT_E",
             [C.FMT_NO_ENC, C.FMT_VXLAN, C.FMT_NVGRE, C.FMT_FC, C.FMT_GPE,
              C.FMT_GENEVE, C.FMT_NSH, C.FMT_IPIP]),
            ("hinic3_compact_cqe_csum_err_type",
             [C.CCSUM_NO_ERROR, C.CCSUM_L3_L4_ERROR, C.CCSUM_OTHER_ERROR,
              C.CCSUM_HW_BYPASS_ERROR])):
        body = re.search(rf"enum {enum} \{{(.*?)\}};", text, re.S).group(1)
        names = [n.strip() for n in re.sub(r"//[^\n]*", "", body).split(",") if n.strip()]
        assert len(names) == len(ours_list), enum
        assert names == sorted(names, key=names.index)   # order preserved
        assert ours_list == list(range(len(names))), enum


# ---- codec -----------------------------------------------------------------------

@pytest.mark.parametrize("form", C.FORMS)
def test_pack_unpack_round_trip(form):
    rng = random.Random(11)
    for _ in range(200):
        words = [rng.getrandbits(32) for _ in range(C.NWORDS[form])]
        entry = C.Cqe(form, words)
        data = entry.pack()
        assert len(data) == entry.default_size()
        back = C.unpack(data, form)
        if form == C.FORM_COMPACT and entry.get("cqe_len") == C.CQE_LEN_8BYTE:
            # an 8-byte entry carries dw0 and the hash only
            assert len(data) == 8
            assert back.words == words[:2] + [0]
        else:
            assert back.words == words
            assert back.fields() == entry.fields()
        assert back.size == len(data)


def test_byte_order_is_big_endian_only_for_the_integrated_entry():
    # length 0x0102, pkt_types = TCP (3), cqe_type = integrate, rx_down = 1
    # -> dw0 = 0xC0030102
    compact = C.build(C.FORM_COMPACT, 0x0102)
    assert compact.words[0] == 0xC0030102
    assert compact.pack()[:4] == bytes.fromhex("c0030102")
    # the ring forms keep host order: vlan_len = 0x0102 << 16
    ring = C.build(C.FORM_SEPARATE, 0x0102)
    assert ring.words[1] == 0x01020000
    assert ring.pack()[4:8] == bytes.fromhex("00000201")
    # same dw0 in the ring, host order
    sep_compact = C.build(C.FORM_SEP_COMPACT, 0x0102)
    assert sep_compact.words[0] == 0xC0030102
    assert sep_compact.pack()[:4] == bytes.fromhex("020103c0")
    assert C.BIG_ENDIAN == {C.FORM_SEPARATE: False, C.FORM_COMPACT: True,
                            C.FORM_SEP_COMPACT: False}


def test_default_sizes():
    assert len(C.build(C.FORM_SEPARATE, 64).pack()) == 64
    assert len(C.build(C.FORM_SEP_COMPACT, 64).pack()) == 64
    assert len(C.build(C.FORM_COMPACT, 64).pack()) == 16
    assert len(C.build(C.FORM_COMPACT, 64, cqe_len=C.CQE_LEN_8BYTE).pack()) == 8
    # the eight dwords of a ring entry occupy its first 32 bytes
    ring = C.build(C.FORM_SEPARATE, 64, vlan_tci=200, rss_hash=0xA5A5A5A5)
    data = ring.pack()
    assert data[32:] == b"\0" * 32
    assert C.unpack(data[:32], C.FORM_SEPARATE).words == ring.words


def test_truncated_and_oversized_entries():
    entry = C.build(C.FORM_SEPARATE, 128, vlan_tci=200)
    assert len(entry.pack(12)) == 12
    # dwords the bytes do not cover read as zero
    short = C.unpack(entry.pack(12), C.FORM_SEPARATE)
    assert short.words[:3] == entry.words[:3]
    assert short.words[3:] == [0, 0, 0, 0, 0]
    assert short.size == 12
    long_data = entry.pack(96)
    assert len(long_data) == 96 and long_data[64:] == b"\0" * 32
    assert C.unpack(b"", C.FORM_COMPACT).words == [0, 0, 0]
    assert C.unpack(b"\xff" * 8, C.FORM_COMPACT).words == [0xFFFFFFFF, 0xFFFFFFFF, 0]


def test_field_access_validates():
    entry = C.zero(C.FORM_SEPARATE)
    entry.set("pkt_len", 0xFFFF)
    assert entry.get("pkt_len") == 0xFFFF
    assert entry.get("length") == 0xFFFF          # alias
    with pytest.raises(ValueError):
        entry.set("pkt_len", 0x10000)
    with pytest.raises(KeyError):
        entry.get("no_such_field")
    compact = C.zero(C.FORM_COMPACT)
    compact.set("pkt_len", 64)                     # alias of length
    compact.set("rss_hash", 7)                     # alias of rss_hash_value
    assert (compact.get("length"), compact.get("rss_hash_value")) == (64, 7)
    with pytest.raises(ValueError):
        compact.set("pkt_types", 8)                # three bits wide
    with pytest.raises(ValueError):
        C.Cqe("nonsense")
    with pytest.raises(ValueError):
        C.Cqe(C.FORM_SEPARATE, [1 << 32])


def test_hwdesc_bridge():
    entry = C.build(C.FORM_COMPACT, 64)
    hw = entry.to_hwdesc()
    assert hw.kind == P.HwKind.CQE and hw.data == entry.pack()
    assert C.Cqe.from_hwdesc(hw, C.FORM_COMPACT).words == entry.words
    with pytest.raises(ValueError):
        C.Cqe.from_hwdesc(C.HwDesc(kind=P.HwKind.FILL, data=b""), C.FORM_COMPACT)


# ---- what the PMD derives ----------------------------------------------------------

@pytest.mark.parametrize("form", C.FORMS)
def test_valid_entry_passes_the_pmd_checks(form):
    entry = C.build(form, 1500, vlan_tci=200, rss_hash=0x12345678, lro_num=3)
    view = C.pmd_view(entry)
    assert view["pkt_len"] == 1500
    assert view["data_len"] == 1500 and view["nb_segs"] == 1
    # the ring forms are accepted because the owner bit is set; the
    # integrated form has no bit to check
    assert view["done"] is (None if form == C.FORM_COMPACT else True)
    assert view["csum_err"] == 0
    assert view["csum_flags"] == (MBUF_F_RX["RX_IP_CKSUM_GOOD"] |
                                  MBUF_F_RX["RX_L4_CKSUM_GOOD"])
    assert view["vlan_tci"] == 200
    assert view["vlan_flags"] == (MBUF_F_RX["RX_VLAN"] |
                                  MBUF_F_RX["RX_VLAN_STRIPPED"])
    assert view["rss_hash"] == 0x12345678 and view["rss_flag"] is True
    assert view["lro_num"] == 3 and view["tso_segsz"] == 500
    assert view["ol_flags"] & MBUF_F_RX["RX_LRO"]
    assert C.expected_ptype(view["ptype_index"], form) == (
        C.RTE_PTYPE_L2_ETHER | C.RTE_PTYPE_L3_IPV4_EXT_UNKNOWN | C.RTE_PTYPE_L4_TCP)


def test_owner_bit_decides_acceptance_on_the_ring():
    for form in (C.FORM_SEPARATE, C.FORM_SEP_COMPACT):
        assert C.pmd_view(C.build(form, 64, done=False))["done"] is False
        assert C.pmd_view(C.build(form, 64, done=True))["done"] is True
        # a zeroed entry is "not done": the PMD reports an empty ring
        assert C.pmd_view(C.zero(form))["done"] is False
    # the integrated entry carries rx_down but the scalar path never reads it
    assert C.pmd_view(C.build(C.FORM_COMPACT, 64, done=False))["done"] is None


def test_checksum_mapping():
    good = MBUF_F_RX["RX_IP_CKSUM_GOOD"] | MBUF_F_RX["RX_L4_CKSUM_GOOD"]
    ip_bad = MBUF_F_RX["RX_IP_CKSUM_BAD"]
    l4_bad = MBUF_F_RX["RX_L4_CKSUM_BAD"]
    assert C.csum_flags(0) == good
    assert C.csum_flags(C.CSUM_HW_CHECK_NONE) == 0
    assert C.csum_flags(C.CSUM_HW_CHECK_NONE | C.CSUM_IP_ERR | C.CSUM_TCP_ERR) == 0
    assert C.csum_flags(C.CSUM_L3_L4_ERR) == 0
    assert C.csum_flags(C.CSUM_IP_ERR) == ip_bad
    assert C.csum_flags(C.CSUM_TCP_ERR) == l4_bad
    assert C.csum_flags(C.CSUM_UDP_ERR | C.CSUM_IP_ERR) == ip_bad | l4_bad
    assert C.csum_flags(C.CSUM_SCTP_ERR) == l4_bad
    # IGMP, ICMP and "other" errors set no mbuf flag
    for bit in (C.CSUM_IGMP_ERR, C.CSUM_ICMPV4_ERR, C.CSUM_ICMPV6_ERR,
                C.CSUM_IPSU_OTHER_ERR):
        assert C.csum_flags(bit) == 0
    # checksum offload switched off on the device
    assert C.csum_flags(0, rx_csum_en=0) == 0
    assert C.compact_csum_err_bits(C.CCSUM_NO_ERROR) == 0
    assert C.compact_csum_err_bits(C.CCSUM_L3_L4_ERROR) == C.CSUM_L3_L4_ERR
    assert C.compact_csum_err_bits(C.CCSUM_OTHER_ERROR) == C.CSUM_IPSU_OTHER_ERR
    assert C.compact_csum_err_bits(C.CCSUM_HW_BYPASS_ERROR) == C.CSUM_HW_CHECK_NONE


def test_vlan_rule():
    vlan = MBUF_F_RX["RX_VLAN"] | MBUF_F_RX["RX_VLAN_STRIPPED"]
    assert C.vlan_result(0, 100) == (0, 0)
    assert C.vlan_result(1, 0) == (0, 0)
    assert C.vlan_result(1, 5) == (vlan, 5)


def test_length_against_the_buffer_and_scatter():
    # non-scatter: the length is taken as is, however large
    view = C.pmd_view(C.build(C.FORM_SEPARATE, 5000), buf_len=2048)
    assert (view["data_len"], view["pkt_len"], view["nb_segs"]) == (5000, 5000, 1)
    # scatter: the first buffer is filled, the rest is chained
    view = C.pmd_view(C.build(C.FORM_SEPARATE, 5000), buf_len=2048, scattered=True)
    assert (view["data_len"], view["pkt_len"], view["nb_segs"]) == (2048, 5000, 3)
    assert C.segments_needed(1500, 2048, False) == 1
    assert C.segments_needed(5000, 2048, False) == 1
    assert C.segments_needed(2048, 2048, True) == 1
    assert C.segments_needed(2049, 2048, True) == 2
    assert C.segments_needed(4096, 2048, True) == 2
    assert C.segments_needed(4097, 2048, True) == 3
    assert C.segments_needed(0, 2048, True) == 1


def test_integrated_entry_shrinks_the_buffer_and_moves_data_off():
    buf_len = 2048
    for cqe_len, cqe_bytes in ((C.CQE_LEN_16BYTE, 16), (C.CQE_LEN_8BYTE, 8)):
        entry = C.build(C.FORM_COMPACT, 64, cqe_len=cqe_len)
        view = C.pmd_view(entry, buf_len=buf_len)
        assert view["rx_buf_len"] == buf_len - cqe_bytes
        assert view["data_off_adjust"] == cqe_bytes
    # cqe_type = separate in the integrated ring: no shrink, no adjust
    entry = C.build(C.FORM_COMPACT, 64, cqe_type=C.CQE_SEPARATE)
    view = C.pmd_view(entry, buf_len=buf_len)
    assert view["rx_buf_len"] == buf_len and view["data_off_adjust"] == 0
    # the 8-byte entry never reads VLAN or NUM_LRO from dw2
    entry = C.build(C.FORM_COMPACT, 64, cqe_len=C.CQE_LEN_8BYTE, vlan_tci=200,
                    vlan_en=True, lro_num=9)
    view = C.pmd_view(entry)
    assert view["vlan_tci"] == 0 and view["vlan_flags"] == 0 and view["lro_num"] == 0
    # ... a 16-byte entry does
    entry = C.build(C.FORM_COMPACT, 64, cqe_len=C.CQE_LEN_16BYTE, vlan_tci=200,
                    vlan_en=True, lro_num=9)
    view = C.pmd_view(entry)
    assert view["vlan_tci"] == 200 and view["lro_num"] == 9


def test_rss_flag_source():
    # ring form: the entry's rss_type decides
    off = C.pmd_view(C.build(C.FORM_SEPARATE, 64, rss_type=0, rss_hash=0xdeadbeef))
    assert off["rss_flag"] is False and off["rss_hash"] is None
    on = C.pmd_view(C.build(C.FORM_SEPARATE, 64, rss_type=4, rss_hash=0xdeadbeef))
    assert on["rss_flag"] is True and on["rss_hash"] == 0xdeadbeef
    # compact forms: the device configuration decides
    for form in (C.FORM_COMPACT, C.FORM_SEP_COMPACT):
        entry = C.build(form, 64, rss_hash=0xdeadbeef)
        assert C.pmd_view(entry, rss_enabled=False)["rss_flag"] is False
        assert C.pmd_view(entry, rss_enabled=True)["rss_hash"] == 0xdeadbeef


def test_ptype_table():
    l2 = C.RTE_PTYPE_L2_ETHER
    v4 = C.RTE_PTYPE_L3_IPV4_EXT_UNKNOWN
    v6 = C.RTE_PTYPE_L3_IPV6_EXT_UNKNOWN
    tcp, udp = C.RTE_PTYPE_L4_TCP, C.RTE_PTYPE_L4_UDP
    assert C.ptype_for_separate(C.ptype_index_separate(C.PKT_TCP, C.L3_IPV4)) == l2 | v4 | tcp
    assert C.ptype_for_separate(C.ptype_index_separate(C.PKT_UDP, C.L3_IPV6)) == l2 | v6 | udp
    assert C.ptype_for_separate(C.ptype_index_separate(C.PKT_SCTP, C.L3_IPV4)) == \
        l2 | v4 | C.RTE_PTYPE_L4_SCTP
    assert C.ptype_for_separate(C.ptype_index_separate(C.PKT_NULL, C.L3_IPV4)) == l2 | v4
    assert C.ptype_for_separate(C.ptype_index_separate(C.PKT_DHCP, C.L3_IPV4)) == \
        l2 | v4 | C.RTE_PTYPE_L4_NONFRAG
    assert C.ptype_for_separate(C.ptype_index_separate(C.PKT_ESP_OVER_IP, C.L3_IPV4)) == \
        l2 | v4 | C.RTE_PTYPE_L4_ESP
    # VXLAN: outer L3 from enc_l3_type, inner L3 from ip_type, inner L4 shifted
    idx = C.ptype_index_separate(C.PKT_TCP, C.L3_IPV4, 0, C.FMT_VXLAN)
    assert C.ptype_for_separate(idx) == (l2 | v4 | udp | C.RTE_PTYPE_TUNNEL_VXLAN |
                                         C.RTE_PTYPE_INNER_L2_ETHER |
                                         C.RTE_PTYPE_INNER_L3_IPV4_EXT_UNKNOWN |
                                         (tcp << C.INNER_L4_SHIFT))
    # IPinIP depends on the TX WQE capability
    idx = C.ptype_index_separate(C.PKT_TCP, C.L3_IPV4, 0, C.FMT_IPIP)
    assert C.ptype_for_separate(idx, compact_tx=False) == \
        l2 | C.RTE_PTYPE_TUNNEL_IP | v4
    assert C.ptype_for_separate(idx, compact_tx=True) == \
        l2 | C.RTE_PTYPE_TUNNEL_IP | v4 | (tcp << C.INNER_L4_SHIFT) | \
        C.RTE_PTYPE_INNER_L3_IPV4_EXT_UNKNOWN
    # NVGRE returns early on a non-compact-TX NIC
    idx = C.ptype_index_separate(C.PKT_TCP, C.L3_IPV4, 0, C.FMT_NVGRE)
    assert C.ptype_for_separate(idx, compact_tx=False) == \
        l2 | v4 | C.RTE_PTYPE_TUNNEL_GRE
    # an unknown L3 type leaves the outer part only
    idx = C.ptype_index_separate(C.PKT_TCP, 2, 0, C.FMT_VXLAN)
    assert C.ptype_for_separate(idx) == l2 | v4 | udp | C.RTE_PTYPE_TUNNEL_VXLAN | \
        C.RTE_PTYPE_INNER_L2_ETHER
    # compact table
    assert C.ptype_for_compact(C.ptype_index_compact(C.PKT_TCP, C.L3_IPV4)) == l2 | v4 | tcp
    assert C.ptype_for_compact(C.ptype_index_compact(C.PKT_UDP, C.L3_IPV6)) == l2 | v6 | udp
    # checksum, multicast and cqe_len bits sit inside the 12-bit index and
    # must not change the packet type
    base = C.ptype_index_compact(C.PKT_TCP, C.L3_IPV4)
    assert C.ptype_for_compact(base | (0x1F << 3)) == C.ptype_for_compact(base)
    assert C.expected_ptype(base, C.FORM_SEP_COMPACT) == C.ptype_for_compact(base)


def test_builder_accepts_names():
    entry = C.build(C.FORM_SEPARATE, 64, csum="tcp", pkt_type="udp", ip_type="IPv6",
                    pkt_format="vxlan")
    assert entry.get("csum_err") == C.CSUM_TCP_ERR
    assert entry.get("pkt_type") == C.PKT_UDP and entry.get("ip_type") == C.L3_IPV6
    assert entry.get("pkt_format") == C.FMT_VXLAN
    compact = C.build(C.FORM_COMPACT, 64, csum="bypass")
    assert compact.get("checksum_err") == C.CCSUM_HW_BYPASS_ERROR
    with pytest.raises(KeyError):
        C.build(C.FORM_SEPARATE, 64, pkt_type="nope")
    with pytest.raises(ValueError):
        C.build(C.FORM_SEPARATE, 0x10000)
    # a VLAN tag implies the enable bit unless told otherwise
    assert C.build(C.FORM_SEPARATE, 64, vlan_tci=7).get("vlan_en") == 1
    assert C.build(C.FORM_SEPARATE, 64, vlan_tci=7, vlan_en=False).get("vlan_en") == 0


def test_form_from_eal_extra():
    assert C.form_from_eal_extra("") == C.FORM_COMPACT
    assert C.form_from_eal_extra("model=sp620") == C.FORM_COMPACT
    assert C.form_from_eal_extra("rx_cqe_compact_en=1 model=sp230") == C.FORM_COMPACT
    assert C.form_from_eal_extra("rx_cqe_compact_en=0") == C.FORM_SEPARATE
    assert C.form_from_eal_extra("rx_cqe_compact_en=0 model=sp620") == C.FORM_SEPARATE
    assert C.form_from_eal_extra("rx_cqe_compact_en=0 model=sp230") == C.FORM_SEP_COMPACT
    assert C.form_from_eal_extra("rx_cqe_compact_en=0 model=sp560") == C.FORM_SEP_COMPACT
    assert C.form_from_eal_extra("--rx_cqe_compact_en=0,model=sp230") == C.FORM_SEP_COMPACT


def test_describe_mentions_every_field():
    for form in C.FORMS:
        text = C.describe(form)
        for f in C.FIELDS[form]:
            assert f.name in text
        assert ("big endian" if C.BIG_ENDIAN[form] else "little endian") in text
