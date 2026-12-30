"""Mutations of rte_flow rules."""

from __future__ import annotations

from .gen import _rand_bytes, _spec_mask
from .model import (ACTION_LAYOUT, ACTION_NAMES, ITEM_LAYOUT, ITEM_NAMES,
                    FlowRule, action, item, pack_fields, unpack_fields)


def _fields(layout) -> list:
    """The real fields of a layout (padding excluded)."""
    return [(name, fmt) for name, fmt in layout if not fmt.endswith("x")]


def _flip_mask_byte(rule: FlowRule, rng) -> FlowRule:
    cands = [i for i, it in enumerate(rule.pattern) if it.mask]
    if not cands:
        return rule
    i = rng.choice(cands)
    it = rule.pattern[i]
    mask = bytearray(it.mask)
    pos = rng.randrange(len(mask))
    mask[pos] ^= 1 << rng.randrange(8)
    pattern = list(rule.pattern)
    pattern[i] = it.__class__(it.type, it.spec, bytes(mask))
    return rule.with_(pattern=pattern)


def _change_field(rule: FlowRule, rng) -> FlowRule:
    """Change one spec field of one item, keeping the layout."""
    cands = [(i, it) for i, it in enumerate(rule.pattern)
             if ITEM_NAMES.get(int(it.type)) in ITEM_LAYOUT and it.spec]
    if not cands:
        return rule
    i, it = rng.choice(cands)
    name = ITEM_NAMES[int(it.type)]
    layout = ITEM_LAYOUT[name]
    values = unpack_fields(layout, it.spec)
    fields = _fields(layout)
    if not fields:
        return rule
    field, fmt = rng.choice(fields)
    if fmt.endswith("s"):
        values[field] = _rand_bytes(rng, len(values.get(field) or b"") or
                                    int(fmt[:-1]))
    else:
        bits = int(fmt[-1]) * 8 if fmt[-1].isdigit() else 32
        values[field] = rng.getrandbits(bits)
    pattern = list(rule.pattern)
    pattern[i] = it.__class__(it.type, pack_fields(layout, values), it.mask)
    return rule.with_(pattern=pattern)


def _mask_field(rule: FlowRule, rng) -> FlowRule:
    """Zero or fill the mask of one field."""
    cands = [(i, it) for i, it in enumerate(rule.pattern)
             if ITEM_NAMES.get(int(it.type)) in ITEM_LAYOUT]
    if not cands:
        return rule
    i, it = rng.choice(cands)
    layout = ITEM_LAYOUT[ITEM_NAMES[int(it.type)]]
    values = unpack_fields(layout, it.mask)
    fields = _fields(layout)
    if not fields:
        return rule
    field, fmt = rng.choice(fields)
    if fmt.endswith("s"):
        values[field] = b"\xff" * int(fmt[:-1]) if rng.random() < 0.5 else b"\x00" * int(fmt[:-1])
    else:
        bits = int(fmt[-1]) * 8 if fmt[-1].isdigit() else 32
        values[field] = (1 << bits) - 1 if rng.random() < 0.5 else 0
    pattern = list(rule.pattern)
    pattern[i] = it.__class__(it.type, it.spec, pack_fields(layout, values))
    return rule.with_(pattern=pattern)


def _drop_item(rule: FlowRule, rng) -> FlowRule:
    body = [it for it in rule.pattern if it.name != "END"]
    if not body:
        return rule
    body.pop(rng.randrange(len(body)))
    return rule.with_(pattern=body + [it for it in rule.pattern if it.name == "END"])


def _dup_item(rule: FlowRule, rng) -> FlowRule:
    body = [it for it in rule.pattern if it.name != "END"]
    if not body:
        return rule
    it = rng.choice(body)
    pos = rng.randrange(len(body) + 1)
    body.insert(pos, it.__class__(it.type, it.spec, it.mask))
    return rule.with_(pattern=body + [it for it in rule.pattern if it.name == "END"])


def _swap_items(rule: FlowRule, rng) -> FlowRule:
    body = [it for it in rule.pattern if it.name != "END"]
    if len(body) < 2:
        return rule
    a, b = rng.sample(range(len(body)), 2)
    body[a], body[b] = body[b], body[a]
    return rule.with_(pattern=body + [it for it in rule.pattern if it.name == "END"])


def _insert_item(rule: FlowRule, rng) -> FlowRule:
    from .model import ITEM_TYPES
    name = rng.choice(sorted(ITEM_TYPES))
    if name in ITEM_LAYOUT and rng.random() < 0.7:
        spec, mask = _spec_mask(name, rng)
        new = item(name, spec, mask)
    else:
        new = item(name, _rand_bytes(rng, rng.randint(0, 24)),
                   _rand_bytes(rng, rng.randint(0, 24)))
    body = [it for it in rule.pattern if it.name != "END"]
    body.insert(rng.randrange(len(body) + 1), new)
    return rule.with_(pattern=body + [it for it in rule.pattern if it.name == "END"])


def _resize_spec(rule: FlowRule, rng) -> FlowRule:
    if not rule.pattern:
        return rule
    i = rng.randrange(len(rule.pattern))
    it = rule.pattern[i]
    spec, mask = it.spec, it.mask
    if spec and rng.random() < 0.5:
        cut = rng.randrange(len(spec))
        spec, mask = spec[:cut], mask[:cut]
    else:
        extra = _rand_bytes(rng, rng.randint(1, 8))
        spec, mask = spec + extra, mask + extra
    pattern = list(rule.pattern)
    pattern[i] = it.__class__(it.type, spec, mask)
    return rule.with_(pattern=pattern)


def _attr(rule: FlowRule, rng) -> FlowRule:
    attr = dict(rule.attr)
    key = rng.choice(("group", "priority", "ingress", "egress", "transfer"))
    if key in ("group", "priority"):
        old = int(attr.get(key, 0))
        new = max(0, old + rng.choice((-1, 1, 2))) & 0xFFFF
        attr[key] = new if new != old else (old + 1) & 0xFFFF
    else:
        attr[key] = 1 - int(attr.get(key, 0))
    return rule.with_(attr=attr)


def _action(rule: FlowRule, rng) -> FlowRule:
    from .model import ACTION_TYPES
    acts = list(rule.actions)
    choice = rng.randrange(6)
    body = [a for a in acts if a.name != "END"]
    end = [a for a in acts if a.name == "END"]
    if choice == 0 and body:
        body.pop(rng.randrange(len(body)))
    elif choice == 1:
        name = rng.choice(sorted(ACTION_TYPES))
        conf = None
        if name in ACTION_LAYOUT and ACTION_LAYOUT[name]:
            conf = unpack_fields(ACTION_LAYOUT[name], b"") | {
                "index": rng.randrange(8)} if name == "QUEUE" else None
        body.insert(rng.randrange(len(body) + 1), action(name, conf))
    elif choice == 2 and body:
        i = rng.randrange(len(body))
        ac = body[i]
        if ac.name == "QUEUE" and len(ac.conf) >= 2:
            conf = bytearray(ac.conf)
            conf[0] = rng.getrandbits(8)
            body[i] = ac.__class__(ac.type, bytes(conf), ac.flags)
    elif choice == 3 and body:
        i = rng.randrange(len(body))
        ac = body[i]
        body[i] = ac.__class__(ac.type, _rand_bytes(rng, rng.randint(0, 48)), ac.flags)
    elif choice == 4:
        body = [a for a in body if a.name in ACTION_NAMES]      # no-op, keeps order
        rng.shuffle(body)
    else:
        end = []                                               # drop the terminator
    return rule.with_(actions=body + end)


def _terminator(rule: FlowRule, rng) -> FlowRule:
    pattern = [it for it in rule.pattern if it.name != "END"]
    actions = [a for a in rule.actions if a.name != "END"]
    if rng.random() < 0.5:
        pattern.append(item("END"))
    else:
        actions.append(action("END"))
    return rule.with_(pattern=pattern, actions=actions)


_MUTATIONS = (
    (_flip_mask_byte, 3), (_change_field, 3), (_mask_field, 2), (_drop_item, 2),
    (_dup_item, 1), (_swap_items, 1), (_insert_item, 2), (_resize_spec, 2),
    (_attr, 2), (_action, 3), (_terminator, 1),
)


def mutate_rule(rule: FlowRule, rng, profile=None) -> FlowRule:
    """Apply one random mutation and return the new rule."""
    funcs = [f for f, _w in _MUTATIONS]
    weights = [w for _f, w in _MUTATIONS]
    return rng.choices(funcs, weights=weights, k=1)[0](rule, rng)
