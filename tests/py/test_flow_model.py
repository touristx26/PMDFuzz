"""rte_flow tables, layouts and the rule model."""

from __future__ import annotations

import struct

import pytest

from pmdfuzz import proto as P
from pmdfuzz.flow import model as M


def test_item_and_action_type_values():
    # rte_flow.h: enum rte_flow_item_type, enum rte_flow_action_type (DPDK 24.11)
    assert (M.ITEM_TYPES["END"], M.ITEM_TYPES["VOID"], M.ITEM_TYPES["ANY"]) == (0, 1, 3)
    assert (M.ITEM_TYPES["ETH"], M.ITEM_TYPES["VLAN"], M.ITEM_TYPES["IPV4"],
            M.ITEM_TYPES["IPV6"]) == (6, 7, 8, 9)
    assert (M.ITEM_TYPES["ICMP"], M.ITEM_TYPES["UDP"], M.ITEM_TYPES["TCP"]) == (10, 11, 12)
    assert (M.ITEM_TYPES["VXLAN"], M.ITEM_TYPES["GRE"], M.ITEM_TYPES["GENEVE"],
            M.ITEM_TYPES["VXLAN_GPE"]) == (14, 18, 24, 25)
    assert (M.ACTION_TYPES["END"], M.ACTION_TYPES["VOID"], M.ACTION_TYPES["QUEUE"],
            M.ACTION_TYPES["DROP"], M.ACTION_TYPES["RSS"]) == (0, 1, 6, 7, 9)


def test_hinic3_surface_is_part_of_the_tables():
    assert set(M.HINIC3_ITEMS) <= set(M.ITEM_TYPES)
    assert set(M.HINIC3_ACTIONS) <= set(M.ACTION_TYPES)
    assert {"ETH", "IPV4", "IPV6", "UDP", "TCP", "VLAN", "VXLAN", "VXLAN_GPE",
            "GENEVE", "GRE", "ICMP"} <= set(M.HINIC3_ITEMS)
    assert {"QUEUE", "RSS", "DROP"} <= set(M.HINIC3_ACTIONS)


def test_layout_sizes_match_the_c_structs():
    # sizeof() of the rte_flow item structs on x86-64
    assert {name: M.item_size(name) for name in M.ITEM_LAYOUT} == {
        "ANY": 4, "ETH": 20, "VLAN": 8, "IPV4": 20, "IPV6": 44, "ICMP": 8,
        "UDP": 8, "TCP": 20, "VXLAN": 8, "VXLAN_GPE": 8, "GENEVE": 8, "GRE": 4,
        "VOID": 0, "END": 0, "INVERT": 0}
    assert {name: M.action_size(name) for name in M.ACTION_LAYOUT} == {
        "QUEUE": 2, "RSS": 40, "MARK": 4, "COUNT": 4, "METER": 4, "DROP": 0,
        "VOID": 0, "END": 0, "FLAG": 0, "PASSTHRU": 0}


def test_type_lookup_accepts_short_full_and_numeric_names():
    assert M.item_type("ETH") == M.item_type("RTE_FLOW_ITEM_TYPE_ETH") == 6
    assert M.action_type("RTE_FLOW_ACTION_TYPE_DROP") == M.action_type("DROP") == 7
    assert M.item_type(42) == 42 and M.action_type(42) == 42
    assert M.item_name(6) == "ETH" and M.item_name(999) == "ITEM_999"
    assert M.action_name(9) == "RSS" and M.action_name(999) == "ACTION_999"
    with pytest.raises(KeyError):
        M.item_type("NOPE")
    with pytest.raises(KeyError):
        M.action_type("RTE_FLOW_ITEM_TYPE_ETH")


def test_fields_are_encoded_as_they_sit_in_memory():
    eth = M.item("ETH", {"dst": bytes.fromhex("001122334455"),
                         "src": bytes.fromhex("66778899aabb"), "type": 0x0800})
    assert len(eth.spec) == 20
    assert eth.spec[:14] == bytes.fromhex("00112233445566778899aabb0800")
    assert eth.spec[14:20] == b"\x00" * 6                 # padding + has_vlan bitfield
    ip = M.item("IPV4", {"src_addr": 0x0A000001, "dst_addr": 0x0A000002, "next_proto_id": 6})
    assert ip.spec[12:16] == bytes.fromhex("0a000001")   # network order
    assert ip.spec[16:20] == bytes.fromhex("0a000002")
    assert ip.spec[9] == 6                                # next_proto_id
    assert M.unpack_fields(M.ITEM_LAYOUT["IPV4"], ip.spec)["src_addr"] == 0x0A000001
    vlan = M.item("VLAN", {"tci": 0x2064, "inner_type": 0x0800, "has_more_vlan": 1})
    assert vlan.spec == struct.pack(">HH", 0x2064, 0x0800) + b"\x01\x00\x00\x00"
    assert M.item("UDP", {"src_port": 1234, "dst_port": 4789}).spec[:4] == b"\x04\xd2\x12\xb5"
    assert M.item("GRE", {"protocol": 0x6558}).spec == b"\x00\x00\x65\x58"


def test_queue_and_rss_action_layouts():
    assert M.action("QUEUE", {"index": 3}).conf == b"\x03\x00"
    rss = M.action("RSS", {"func": 1, "level": 0, "types": 0x1C, "key_len": 0, "queue_num": 0})
    assert len(rss.conf) == 40
    assert rss.conf[0:4] == b"\x01\x00\x00\x00"
    assert rss.conf[8:16] == (0x1C).to_bytes(8, "little")
    assert rss.conf[24:40] == b"\x00" * 16                # key and queue pointers are NULL
    assert M.action("DROP").conf == b""


def test_items_accept_raw_bytes_hex_and_defaults():
    assert M.item("MARK", b"\x01\x02").spec == b"\x01\x02"
    assert M.item("MARK", "0102").spec == b"\x01\x02"
    assert M.item("ETH").spec == b"\x00" * 20              # zeroed struct, not a wildcard
    assert M.item("END").wildcard
    assert M.FlowItem(M.ITEM_TYPES["IPV4"]).wildcard
    assert M.action("MARK", b"\x01\x02").conf == b"\x01\x02"
    with pytest.raises(ValueError):
        M.item("ETH", {"dst": b"\x00" * 7})                # does not fit


def test_prefix_mask():
    assert M.prefix_mask(0x0A000001, 32) == 0xFFFFFFFF
    assert M.prefix_mask(0x0A000001, 24) == 0xFFFFFF00
    assert M.prefix_mask(0x0A000001, 0) == 0
    assert M.prefix_mask(0xC000, 8, 16) == 0xFF00
    assert M.prefix_mask(1, 99, 32) == 0xFFFFFFFF


def test_unpack_reads_past_the_end_as_missing():
    values = M.unpack_fields(M.ITEM_LAYOUT["ETH"], b"\x01\x02")
    assert values["dst"] == b""                           # a partial field is missing
    assert values["src"] == b"" and values["type"] is None and values["has_vlan"] is None
    full = M.unpack_fields(M.ITEM_LAYOUT["ETH"], b"\x01" * 14)
    assert full["dst"] == b"\x01" * 6 and full["src"] == b"\x01" * 6 and full["type"] == 0x0101
    assert full["has_vlan"] is None                    # the bitfield is past the 14 bytes


def test_blob_round_trip():
    rule = M.FlowRule(
        attr={"group": 2, "priority": 1, "ingress": 1, "egress": 0, "transfer": 0},
        pattern=[M.item("ETH", {"type": 0x0800}, {"type": 0xFFFF}),
                 M.item("IPV4", {"src_addr": 0x0A000001}, {"src_addr": M.prefix_mask(0x0A000001, 24)}),
                 M.item("TCP", {"dst_port": 80}, {"dst_port": 0xFFFF}),
                 M.item("END")],
        actions=[M.action("QUEUE", {"index": 1}), M.action("END")])
    blob = M.to_blob(rule)
    hdr, items, actions = P.decode_flow_blob(blob)
    assert (hdr.group, hdr.priority, hdr.ingress, hdr.egress, hdr.transfer) == (2, 1, 1, 0, 0)
    assert hdr.n_items == 4 and hdr.n_actions == 2
    assert items[0][1] == rule.pattern[0].spec and items[1][2] == rule.pattern[1].mask
    assert M.from_blob(blob) == rule


def test_describe_and_rule_from_dict_round_trip():
    rule = M.FlowRule(
        pattern=[M.item("ETH", {"dst": b"\x01" * 6}, {"dst": b"\xff" * 6}),
                 M.item("IPV4", {"next_proto_id": 6}),
                 M.item("MARK", b"\x01\x02\x03"),          # unsupported: raw bytes
                 M.item("END")],
        actions=[M.action("RSS", {"types": 0x1C}), M.action("END")])
    d = M.describe(rule)
    assert [p["item"] for p in d["pattern"]] == ["ETH", "IPV4", "MARK", "END"]
    assert d["pattern"][0]["spec"]["dst"] == b"\x01" * 6
    assert d["pattern"][2]["spec_hex"] == "010203"
    assert d["actions"][0]["conf"]["types"] == 0x1C
    assert M.rule_from_dict(d) == rule


def test_truncated_specs_survive_the_round_trip():
    rule = M.FlowRule(pattern=[M.item("IPV4", b"\x45\x00"), M.item("END")], actions=[])
    assert M.rule_from_dict(M.describe(rule)) == rule
    assert M.from_blob(M.to_blob(rule)) == rule


def test_rule_from_dict_fills_the_default_attr():
    rule = M.rule_from_dict({"pattern": [{"type": 0}], "actions": []})
    assert rule.attr == {"group": 0, "priority": 0, "ingress": 1, "egress": 0, "transfer": 0}
    assert rule.pattern[0].name == "END"
