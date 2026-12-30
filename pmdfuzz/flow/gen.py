"""Random rte_flow rules: mostly sensible ones, and deliberately broken ones."""

from __future__ import annotations

import struct

from ..abi import Abi
from .model import (ACTION_LAYOUT, ACTION_TYPES, HINIC3_ACTIONS, HINIC3_ITEMS,
                    ITEM_LAYOUT, ITEM_TYPES, FlowItem, FlowRule, action, item,
                    prefix_mask)

# Layer sequences that make sense as a pattern.
TEMPLATES = (
    ["ETH"], ["ETH", "IPV4"], ["ETH", "IPV6"], ["ETH", "VLAN", "IPV4"],
    ["ETH", "VLAN", "IPV6"], ["ETH", "IPV4", "TCP"], ["ETH", "IPV4", "UDP"],
    ["ETH", "IPV4", "ICMP"], ["ETH", "IPV6", "TCP"], ["ETH", "IPV6", "UDP"],
    ["ETH", "IPV6", "ICMP"], ["ETH", "VLAN", "IPV4", "TCP"],
    ["ETH", "VLAN", "IPV4", "UDP"],
    ["ETH", "IPV4", "UDP", "VXLAN", "ETH", "IPV4"],
    ["ETH", "IPV4", "UDP", "VXLAN", "ETH", "IPV4", "TCP"],
    ["ETH", "IPV4", "UDP", "VXLAN", "ETH", "IPV6", "UDP"],
    ["ETH", "IPV4", "UDP", "VXLAN_GPE", "ETH", "IPV4", "UDP"],
    ["ETH", "IPV4", "UDP", "GENEVE", "ETH", "IPV4", "TCP"],
    ["ETH", "IPV4", "GRE", "IPV4", "TCP"], ["ETH", "IPV4", "GRE", "IPV6", "UDP"],
    ["ANY"], ["VOID", "ETH", "IPV4"],
)

# Fields a rule normally does not match on (lengths, checksums, reserved).
_UNMATCHED = {
    "version_ihl", "total_length", "packet_id", "fragment_offset", "hdr_checksum",
    "payload_len", "vtc_flow", "ext_flags", "dgram_len", "dgram_cksum",
    "sent_seq", "recv_ack", "data_off", "rx_win", "cksum", "tcp_urp",
    "icmp_cksum", "icmp_seq_nb", "rsvd0", "rsvd1", "flags", "has_vlan",
    "has_more_vlan", "ver_opt_len_o_c_rsvd0", "c_rsvd0_ver", "_pad",
}

_PLAUSIBLE = {
    "type": (0x0800, 0x86DD, 0x8100, 0x88A8),
    "inner_type": (0x0800, 0x86DD),
    "next_proto_id": (6, 17, 132, 1, 47),
    "proto": (6, 17, 132, 58, 47),
    "tcp_flags": (0x02, 0x10, 0x18, 0x11),
    "icmp_type": (8, 0, 3, 11),
    "icmp_code": (0,),
    "protocol": (0x6558, 0x0800, 0x86DD),
    "data_off": (0x50, 0x60, 0x40),
    "time_to_live": (64, 1, 255),
    "hop_limits": (64, 1, 255),
    "num": (1, 2, 3),
}

# Rate at which a "valid" rule carries one type the PMD does not implement.
UNSUPPORTED_RATE = 0.05


def _rand_bytes(rng, n: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(n))


def _spec_mask(name: str, rng) -> tuple:
    """Plausible spec and mask for one item."""
    spec: dict = {}
    mask: dict = {}
    match_all = rng.random() < 0.5
    for field, fmt in ITEM_LAYOUT[name]:
        if fmt.endswith("x"):
            continue
        size = struct.calcsize(fmt)
        if fmt.endswith("s"):
            value = _rand_bytes(rng, size)
            if field == "vni":
                value = bytes((0,)) + value[1:]
            spec[field] = value
            mask[field] = b"\xff" * size if (match_all or rng.random() < 0.7) else b"\x00" * size
            continue
        if field in _UNMATCHED:
            spec[field] = rng.choice(_PLAUSIBLE[field]) if field in _PLAUSIBLE else 0
            if field == "flags":
                spec[field] = 0x08
            mask[field] = 0
            continue
        if field in ("src_addr", "dst_addr"):
            value = rng.getrandbits(32)
            spec[field] = value
            mask[field] = prefix_mask(value, rng.choice((32, 32, 24, 16, 8)))
            continue
        if field in ("src_port", "dst_port"):
            value = rng.choice((80, 443, 53, 4789, 6081, rng.randint(1, 65535)))
            spec[field] = value
            mask[field] = prefix_mask(value, rng.choice((16, 16, 8, 0)), 16)
            continue
        if field == "tci":
            value = (rng.randrange(8) << 13) | rng.randrange(4096)
            spec[field] = value
            mask[field] = 0xFFFF if (match_all or rng.random() < 0.7) else 0x0FFF
            continue
        choices = _PLAUSIBLE.get(field)
        value = rng.choice(choices) if choices else rng.getrandbits(size * 8)
        spec[field] = value
        ones = (1 << (size * 8)) - 1
        mask[field] = ones if (match_all or rng.random() < 0.7) else 0
    return spec, mask


def _action(rng, abi: Abi, allowed=None):
    """A QUEUE, RSS or DROP action; None when the profile allows none of them."""
    kinds = [k for k in ("QUEUE", "QUEUE", "RSS", "DROP")
             if allowed is None or k in allowed]
    if not kinds:
        return None
    kind = rng.choice(kinds)
    if kind == "QUEUE":
        return action("QUEUE", {"index": rng.randrange(4)})
    if kind == "RSS":
        names = rng.sample(sorted(abi.rss), rng.randint(1, 4))
        types = 0
        for name in names:
            types |= abi.rss[name]
        return action("RSS", {"func": rng.choice((0, 1)), "level": rng.choice((0, 0, 1, 2)),
                              "types": types, "key_len": 0, "queue_num": 0,
                              "key_ptr": 0, "queue_ptr": 0})
    return action("DROP")


def _supported(profile, items: bool) -> tuple:
    if profile is not None:
        names = getattr(profile, "flow_items" if items else "flow_actions", None)
        if names:
            return tuple(names)
    return HINIC3_ITEMS if items else HINIC3_ACTIONS


def _unsupported(rng, profile, items: bool) -> str:
    table = ITEM_TYPES if items else ACTION_TYPES
    supported = set(_supported(profile, items))
    pool = [name for name in table if name not in supported]
    return rng.choice(pool) if pool else ("END" if items else "DROP")


def _templates(profile) -> list:
    """Templates whose layers the profile allows."""
    supported = set(_supported(profile, True))
    fitting = [list(t) for t in TEMPLATES if set(t) <= supported]
    if fitting:
        return fitting
    first = [n for n in _supported(profile, True) if n != "END"][:1]
    return [first or ["VOID"]]


def random_rule(rng, profile=None, valid: bool = True) -> FlowRule:
    """A random rule.

    With ``valid`` the rule is well formed and uses only what the profile
    (by default: what hinic3 implements) allows, except that now and then it
    carries exactly one type the PMD does not implement. Without it the rule
    is noise: random types, raw bytes, missing terminators.
    """
    abi = Abi()
    if valid:
        layers = list(rng.choice(_templates(profile)))
        pattern = []
        for name in layers:
            if rng.random() < 0.08:
                pattern.append(FlowItem(ITEM_TYPES[name]))   # NULL spec and mask
                continue
            spec, mask = _spec_mask(name, rng)
            pattern.append(item(name, spec, mask))
        supported_actions = _supported(profile, False)
        first = _action(rng, abi, set(supported_actions))
        if first is None:
            first = action(next((n for n in supported_actions if n != "END"), "VOID"))
        actions = [first]
        if rng.random() < UNSUPPORTED_RATE:
            # exactly one entry the PMD does not implement
            if rng.random() < 0.5:
                pattern[rng.randrange(len(pattern))] = item(
                    _unsupported(rng, profile, True), _rand_bytes(rng, rng.choice((0, 4, 8, 16))))
            else:
                actions.append(action(_unsupported(rng, profile, False),
                                      _rand_bytes(rng, rng.choice((0, 4, 8)))))
        pattern.append(item("END"))
        actions.append(action("END"))
        attr = {
            "group": 0 if rng.random() < 0.7 else rng.randint(1, 3),
            "priority": 0 if rng.random() < 0.7 else rng.randint(1, 2),
            "ingress": 1 if rng.random() < 0.92 else 0,
            "egress": 1 if rng.random() < 0.05 else 0,
            "transfer": 1 if rng.random() < 0.05 else 0,
        }
        if not (attr["ingress"] or attr["egress"] or attr["transfer"]):
            attr["ingress"] = 1                 # a rule needs a direction
        return FlowRule(attr=attr, pattern=pattern, actions=actions)

    pattern = []
    for _ in range(rng.choice((0, 1, 1, 2, 3, 5))):
        name = rng.choice(sorted(ITEM_TYPES))
        if rng.random() < 0.5:
            pattern.append(item(name, _rand_bytes(rng, rng.randint(0, 40)),
                                _rand_bytes(rng, rng.randint(0, 40))))
        else:
            spec, mask = _spec_mask(name, rng) if name in ITEM_LAYOUT else ({}, {})
            pattern.append(item(name, spec, mask))
    if rng.random() < 0.5:
        pattern.append(item("END"))
    actions = []
    for _ in range(rng.choice((0, 1, 1, 2, 3))):
        name = rng.choice(sorted(ACTION_TYPES))
        conf = _rand_bytes(rng, rng.randint(0, 48)) if rng.random() < 0.6 else None
        actions.append(action(name, conf))
    if rng.random() < 0.4:
        actions.append(action("END"))
    attr = {"group": rng.choice((0, 0, 1, 2, 0xFFFF)),
            "priority": rng.choice((0, 1, 2, 0xFFFF)),
            "ingress": rng.randint(0, 1), "egress": rng.randint(0, 1),
            "transfer": rng.randint(0, 1)}
    return FlowRule(attr=attr, pattern=pattern, actions=actions)
