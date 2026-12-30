"""rte_flow rules: 24.11 item and action tables, and the struct layouts.

Types and layouts are taken from ``lib/ethdev/rte_flow.h`` of DPDK 24.11
(line numbers in comments refer to that file). Only the items and actions
hinic3 implements have a layout; every other type can still be carried as
raw bytes, which is how unsupported types get fuzzed.

A field is encoded exactly as it sits in memory: integers are little endian
unless the format says ``>`` (the network-order fields). Byte fields are
``Ns``. Padding and bitfields are part of the layout so that the encoded size
equals ``sizeof`` the C struct.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .. import proto as P

# ---- type tables (rte_flow.h:153 item types, :2290 action types) -----------

ITEM_TYPES = {
    "END": 0, "VOID": 1, "INVERT": 2, "ANY": 3, "PORT_ID": 4, "RAW": 5,
    "ETH": 6, "VLAN": 7, "IPV4": 8, "IPV6": 9, "ICMP": 10, "UDP": 11,
    "TCP": 12, "SCTP": 13, "VXLAN": 14, "NVGRE": 16, "MPLS": 17, "GRE": 18,
    "GTP": 20, "ESP": 23, "GENEVE": 24, "VXLAN_GPE": 25, "IPV6_EXT": 27,
    "MARK": 34, "META": 35, "PPPOES": 38, "PPPOED": 39, "AH": 43,
    "GENEVE_OPT": 50, "L2TPV2": 56,
}

ACTION_TYPES = {
    "END": 0, "VOID": 1, "PASSTHRU": 2, "MARK": 4, "FLAG": 5, "QUEUE": 6,
    "DROP": 7, "COUNT": 8, "RSS": 9, "PF": 10, "VF": 11, "PORT_ID": 12,
    "METER": 13, "SECURITY": 14, "OF_POP_VLAN": 16, "OF_PUSH_VLAN": 17,
    "VXLAN_ENCAP": 22, "VXLAN_DECAP": 23, "NVGRE_ENCAP": 24, "NVGRE_DECAP": 25,
    "RAW_ENCAP": 26, "RAW_DECAP": 27,
}

ITEM_NAMES = {v: k for k, v in ITEM_TYPES.items()}
ACTION_NAMES = {v: k for k, v in ACTION_TYPES.items()}

# What hinic3 implements (docs/PMD_NOTES.md §7, hinic3_pmd_flow.c).
HINIC3_ITEMS = ("ETH", "IPV4", "IPV6", "UDP", "TCP", "VLAN", "VXLAN", "VXLAN_GPE",
                "GENEVE", "GRE", "ICMP", "ANY", "VOID", "END")
HINIC3_ACTIONS = ("QUEUE", "RSS", "DROP", "VOID", "END")

# ---- layouts ---------------------------------------------------------------
# name -> [(field, struct format)], in memory order

ITEM_LAYOUT: dict[str, list[tuple[str, str]]] = {
    # struct rte_flow_item_any (rte_flow.h:792)
    "ANY": [("num", "<I")],
    # struct rte_flow_item_eth (rte_flow.h:886): 14-byte header, 2 bytes of
    # padding, then the has_vlan bitfield
    "ETH": [("dst", "6s"), ("src", "6s"), ("type", ">H"), ("_pad", "2x"),
            ("has_vlan", "<I")],
    # struct rte_flow_item_vlan (rte_flow.h:927)
    "VLAN": [("tci", ">H"), ("inner_type", ">H"), ("has_more_vlan", "<I")],
    # struct rte_flow_item_ipv4 (rte_flow.h:959) wraps struct rte_ipv4_hdr
    # (lib/net/rte_ip4.h:42)
    "IPV4": [("version_ihl", "B"), ("type_of_service", "B"),
             ("total_length", ">H"), ("packet_id", ">H"),
             ("fragment_offset", ">H"), ("time_to_live", "B"),
             ("next_proto_id", "B"), ("hdr_checksum", ">H"),
             ("src_addr", ">I"), ("dst_addr", ">I")],
    # struct rte_flow_item_ipv6 (rte_flow.h:980) wraps struct rte_ipv6_hdr
    # (lib/net/rte_ip6.h) plus the has_*_ext bitfields
    "IPV6": [("vtc_flow", ">I"), ("payload_len", ">H"), ("proto", "B"),
             ("hop_limits", "B"), ("src_addr", "16s"), ("dst_addr", "16s"),
             ("ext_flags", "<I")],
    # struct rte_flow_item_icmp (rte_flow.h:1031), struct rte_icmp_hdr
    # (lib/net/rte_icmp.h:44)
    "ICMP": [("icmp_type", "B"), ("icmp_code", "B"), ("icmp_cksum", ">H"),
             ("icmp_ident", ">H"), ("icmp_seq_nb", ">H")],
    # struct rte_flow_item_udp (rte_flow.h:1050), struct rte_udp_hdr
    # (lib/net/rte_udp.h:24)
    "UDP": [("src_port", ">H"), ("dst_port", ">H"), ("dgram_len", ">H"),
            ("dgram_cksum", ">H")],
    # struct rte_flow_item_tcp (rte_flow.h:1069), struct rte_tcp_hdr
    # (lib/net/rte_tcp.h:24)
    "TCP": [("src_port", ">H"), ("dst_port", ">H"), ("sent_seq", ">I"),
            ("recv_ack", ">I"), ("data_off", "B"), ("tcp_flags", "B"),
            ("rx_win", ">H"), ("cksum", ">H"), ("tcp_urp", ">H")],
    # struct rte_flow_item_vxlan (rte_flow.h:1112)
    "VXLAN": [("flags", "B"), ("rsvd0", "3s"), ("vni", "3s"), ("rsvd1", "B")],
    # struct rte_flow_item_vxlan_gpe (rte_flow.h:1360)
    "VXLAN_GPE": [("flags", "B"), ("rsvd0", "2s"), ("protocol", "B"),
                  ("vni", "3s"), ("rsvd1", "B")],
    # struct rte_flow_item_geneve (rte_flow.h:1334)
    "GENEVE": [("ver_opt_len_o_c_rsvd0", ">H"), ("protocol", ">H"),
               ("vni", "3s"), ("rsvd1", "B")],
    # struct rte_flow_item_gre (rte_flow.h:1213)
    "GRE": [("c_rsvd0_ver", ">H"), ("protocol", ">H")],
    # no specification structure
    "VOID": [], "END": [], "INVERT": [],
}

ACTION_LAYOUT: dict[str, list[tuple[str, str]]] = {
    # struct rte_flow_action_queue (rte_flow.h:3368)
    "QUEUE": [("index", "<H")],
    # struct rte_flow_action_rss (rte_flow.h:3484). key and queue are pointers
    # in C; they are always sent as NULL (see RSS_QUEUE_LIST for the queue
    # list, which follows the struct instead of being pointed at).
    "RSS": [("func", "<I"), ("level", "<I"), ("types", "<Q"),
            ("key_len", "<I"), ("queue_num", "<I"), ("key_ptr", "<Q"),
            ("queue_ptr", "<Q")],
    # struct rte_flow_action_mark (rte_flow.h:3343), count (:3450), meter (:3566)
    "MARK": [("id", "<I")],
    "COUNT": [("id", "<I")],
    "METER": [("mtr_id", "<I")],
    # no configuration structure
    "DROP": [], "VOID": [], "END": [], "FLAG": [], "PASSTHRU": [],
}

#: fz_flow_action.flags: an RSS action's conf is followed by queue_num
#: little-endian u16 queue indices. Never set unless the worker honours it.
RSS_QUEUE_LIST = 0x1

# enum rte_eth_hash_function (lib/ethdev/rte_ethdev.h)
HASH_FUNCTIONS = {"DEFAULT": 0, "TOEPLITZ": 1, "SIMPLE_XOR": 2,
                  "SYMMETRIC_TOEPLITZ": 3, "SIMPLE_XOR_SORT": 4}


def _short(name: str, table: dict[str, int]) -> str:
    if name in table:
        return name
    for prefix in ("RTE_FLOW_ITEM_TYPE_", "RTE_FLOW_ACTION_TYPE_"):
        if name.startswith(prefix) and name[len(prefix):] in table:
            return name[len(prefix):]
    raise KeyError(f"unknown rte_flow type {name!r}")


def item_type(name) -> int:
    """Type value of an item, by short name, full macro name or number."""
    if isinstance(name, int):
        return name
    return ITEM_TYPES[_short(str(name), ITEM_TYPES)]


def action_type(name) -> int:
    if isinstance(name, int):
        return name
    return ACTION_TYPES[_short(str(name), ACTION_TYPES)]


def item_name(value: int) -> str:
    return ITEM_NAMES.get(int(value), f"ITEM_{int(value)}")


def action_name(value: int) -> str:
    return ACTION_NAMES.get(int(value), f"ACTION_{int(value)}")


def field_size(fmt: str) -> int:
    return struct.calcsize(fmt)


def layout_size(layout: list[tuple[str, str]]) -> int:
    return sum(field_size(fmt) for _name, fmt in layout)


def item_size(name: str) -> int:
    return layout_size(ITEM_LAYOUT[_short(name, ITEM_TYPES)])


def action_size(name: str) -> int:
    return layout_size(ACTION_LAYOUT[_short(name, ACTION_TYPES)])


def pack_fields(layout: list[tuple[str, str]], values: dict) -> bytes:
    """Encode ``values`` (missing fields default to zero) with ``layout``."""
    out = bytearray()
    for name, fmt in layout:
        if fmt.endswith("x"):
            out += b"\x00" * field_size(fmt)
            continue
        value = values.get(name, b"" if fmt.endswith("s") else 0)
        if value is None:
            value = b"" if fmt.endswith("s") else 0
        if fmt.endswith("s"):
            # byte fields arrive as bytes, or as hex strings from JSON
            raw = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
            size = field_size(fmt)
            if len(raw) > size:
                raise ValueError(f"{name}: {len(raw)} bytes do not fit in {size}")
            out += raw + b"\x00" * (size - len(raw))
        else:
            out += struct.pack(fmt, int(value) & ((1 << (field_size(fmt) * 8)) - 1))
    return bytes(out)


def unpack_fields(layout: list[tuple[str, str]], data: bytes) -> dict:
    """Decode ``data`` with ``layout``; fields past the end read as zero."""
    out: dict = {}
    off = 0
    for name, fmt in layout:
        size = field_size(fmt)
        if fmt.endswith("x"):
            off += size
            continue
        chunk = data[off:off + size]
        off += size
        if len(chunk) < size:
            out[name] = b"" if fmt.endswith("s") else None
            continue
        value = struct.unpack(fmt, chunk)[0]
        out[name] = value if fmt.endswith("s") else int(value)
    return out


def prefix_mask(value: int, bits: int, width: int = 32) -> int:
    """Mask keeping the top ``bits`` of a ``width``-bit value."""
    bits = max(0, min(bits, width))
    if bits == 0:
        return 0
    return ((1 << bits) - 1) << (width - bits)


# ---- rule model ------------------------------------------------------------

@dataclass
class FlowItem:
    type: int
    spec: bytes = b""
    mask: bytes = b""

    @property
    def name(self) -> str:
        return item_name(self.type)

    @property
    def wildcard(self) -> bool:
        return not self.spec and not self.mask


@dataclass
class FlowAction:
    type: int
    conf: bytes = b""
    flags: int = 0

    @property
    def name(self) -> str:
        return action_name(self.type)


@dataclass
class FlowRule:
    attr: dict = field(default_factory=lambda: {"group": 0, "priority": 0,
                                                "ingress": 1, "egress": 0,
                                                "transfer": 0})
    pattern: list[FlowItem] = field(default_factory=list)
    actions: list[FlowAction] = field(default_factory=list)

    def with_(self, **kw) -> "FlowRule":
        from dataclasses import replace
        return replace(self, **kw)


def _encode(layout, value) -> bytes:
    """Field dict -> struct bytes; raw bytes / hex strings pass through."""
    if value is None:
        return pack_fields(layout, {})
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return bytes.fromhex(value)
    return pack_fields(layout, value)


def item(name, spec: dict | None = None, mask: dict | None = None) -> FlowItem:
    """Build an item from field values; unknown types take raw bytes."""
    value = item_type(name)
    short = ITEM_NAMES.get(value)
    layout = ITEM_LAYOUT.get(short) if short is not None else None
    if layout is None:
        return FlowItem(value, _encode([], spec), _encode([], mask))
    return FlowItem(value, _encode(layout, spec), _encode(layout, mask))


def action(name, conf: dict | None = None, flags: int = 0) -> FlowAction:
    value = action_type(name)
    short = ACTION_NAMES.get(value)
    layout = ACTION_LAYOUT.get(short) if short is not None else None
    if layout is None:
        return FlowAction(value, _encode([], conf), flags)
    return FlowAction(value, _encode(layout, conf), flags)


def decode_item(it: FlowItem) -> dict:
    short = ITEM_NAMES.get(int(it.type))
    layout = ITEM_LAYOUT.get(short) if short is not None else None
    out = {"item": it.name, "type": int(it.type), "spec_len": len(it.spec),
           "mask_len": len(it.mask), "wildcard": it.wildcard,
           "spec_hex": it.spec.hex(), "mask_hex": it.mask.hex()}
    if layout is not None:
        out["spec"] = unpack_fields(layout, it.spec)
        out["mask"] = unpack_fields(layout, it.mask)
        out["size"] = layout_size(layout)
    return out


def decode_action(ac: FlowAction) -> dict:
    short = ACTION_NAMES.get(int(ac.type))
    layout = ACTION_LAYOUT.get(short) if short is not None else None
    out = {"action": ac.name, "type": int(ac.type), "conf_len": len(ac.conf),
           "flags": int(ac.flags), "conf_hex": ac.conf.hex()}
    if layout is not None:
        out["conf"] = unpack_fields(layout, ac.conf)
        out["size"] = layout_size(layout)
    return out


def describe(rule: FlowRule) -> dict:
    """JSON-friendly view of a rule, with item and action names."""
    return {
        "attr": dict(rule.attr),
        "pattern": [decode_item(it) for it in rule.pattern],
        "actions": [decode_action(ac) for ac in rule.actions],
    }


def _values_from(raw, layout) -> dict:
    """Accept either a decoded field dict or raw bytes."""
    if isinstance(raw, (bytes, bytearray)):
        return unpack_fields(layout, bytes(raw))
    if isinstance(raw, dict):
        return raw
    return {}


def rule_from_dict(d: dict) -> FlowRule:
    """Rebuild a rule from :func:`describe` output.

    The raw hex is used when present, so that truncated or over-long specs
    survive the round trip; otherwise the decoded fields are re-encoded.
    """
    pattern = []
    for it in d.get("pattern", ()):
        t = int(it["type"])
        if "spec_hex" in it:
            pattern.append(FlowItem(t, bytes.fromhex(it["spec_hex"]),
                                    bytes.fromhex(it.get("mask_hex", ""))))
            continue
        short = ITEM_NAMES.get(t)
        layout = ITEM_LAYOUT.get(short) if short is not None else None
        spec, mask = it.get("spec", {}), it.get("mask", {})
        if layout is None:
            pattern.append(FlowItem(t,
                                    bytes.fromhex(spec) if isinstance(spec, str) else bytes(spec),
                                    bytes.fromhex(mask) if isinstance(mask, str) else bytes(mask)))
        else:
            pattern.append(item(t, _values_from(spec, layout), _values_from(mask, layout)))
    actions = []
    for ac in d.get("actions", ()):
        t = int(ac["type"])
        if "conf_hex" in ac:
            actions.append(FlowAction(t, bytes.fromhex(ac["conf_hex"]),
                                      int(ac.get("flags", 0))))
            continue
        short = ACTION_NAMES.get(t)
        layout = ACTION_LAYOUT.get(short) if short is not None else None
        conf = ac.get("conf", {})
        if layout is None:
            actions.append(FlowAction(t,
                                      bytes.fromhex(conf) if isinstance(conf, str) else bytes(conf),
                                      int(ac.get("flags", 0))))
        else:
            actions.append(action(t, _values_from(conf, layout), int(ac.get("flags", 0))))
    attr = {"group": 0, "priority": 0, "ingress": 1, "egress": 0, "transfer": 0}
    attr.update({k: int(v) for k, v in (d.get("attr") or {}).items()
                 if k in attr})
    return FlowRule(attr=attr, pattern=pattern, actions=actions)


def to_blob(rule: FlowRule) -> bytes:
    """Serialize a rule as the body of FZ_OP_FLOW_VALIDATE / _CREATE."""
    hdr = P.FlowHdrWire(len(rule.pattern), len(rule.actions),
                        int(rule.attr.get("group", 0)) & 0xFFFF,
                        int(rule.attr.get("priority", 0)) & 0xFFFF,
                        1 if rule.attr.get("ingress", 1) else 0,
                        1 if rule.attr.get("egress", 0) else 0,
                        1 if rule.attr.get("transfer", 0) else 0, 0)
    out = [P.encode_flow_hdr(hdr)]
    for it in rule.pattern:
        out.append(P.encode_flow_item(P.FlowItemWire(int(it.type), 0, len(it.spec),
                                                    len(it.mask)), it.spec, it.mask))
    for ac in rule.actions:
        out.append(P.encode_flow_action(P.FlowActionWire(int(ac.type), int(ac.flags),
                                                        len(ac.conf)), ac.conf))
    return b"".join(out)


def from_blob(data: bytes) -> FlowRule:
    hdr, items, actions = P.decode_flow_blob(data)
    return FlowRule(
        attr={"group": hdr.group, "priority": hdr.priority, "ingress": hdr.ingress,
              "egress": hdr.egress, "transfer": hdr.transfer},
        pattern=[FlowItem(it.type, spec, mask) for it, spec, mask in items],
        actions=[FlowAction(ac.type, conf, ac.flags) for ac, conf in actions])
