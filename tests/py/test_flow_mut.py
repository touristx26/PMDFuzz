"""Rule mutations."""

from __future__ import annotations

import random

from pmdfuzz.flow import model as M
from pmdfuzz.flow.gen import random_rule
from pmdfuzz.flow.mut import (_action, _attr, _change_field, _drop_item, _dup_item,
                              _flip_mask_byte, _insert_item, _mask_field, _resize_spec,
                              _swap_items, _terminator, mutate_rule)


def base() -> M.FlowRule:
    return M.FlowRule(
        attr={"group": 0, "priority": 0, "ingress": 1, "egress": 0, "transfer": 0},
        pattern=[M.item("ETH", {"type": 0x0800}, {"type": 0xFFFF}),
                 M.item("IPV4", {"src_addr": 0x0A000001, "next_proto_id": 6},
                        {"src_addr": 0xFFFFFFFF, "next_proto_id": 0xFF}),
                 M.item("TCP", {"dst_port": 80}, {"dst_port": 0xFFFF}),
                 M.item("END")],
        actions=[M.action("QUEUE", {"index": 0}), M.action("END")])


def test_each_mutation_keeps_the_rule_serializable():
    rng = random.Random(1)
    rule = base()
    for _ in range(500):
        rule = mutate_rule(rule, rng)
        assert M.from_blob(M.to_blob(rule)) == rule


def test_mutations_change_something():
    rng = random.Random(2)
    changed = 0
    for _ in range(300):
        rule = random_rule(rng)
        if M.to_blob(mutate_rule(rule, rng)) != M.to_blob(rule):
            changed += 1
    assert changed > 250


def test_flip_mask_byte_flips_one_bit():
    rng = random.Random(3)
    for _ in range(20):
        rule = base()
        out = _flip_mask_byte(rule, rng)
        changed = [i for i, (a, b) in enumerate(zip(rule.pattern, out.pattern)) if a != b]
        assert len(changed) == 1
        before, after = rule.pattern[changed[0]].mask, out.pattern[changed[0]].mask
        diffs = [i for i, (a, b) in enumerate(zip(before, after)) if a != b]
        assert len(diffs) == 1
        x = before[diffs[0]] ^ after[diffs[0]]
        assert x and x & (x - 1) == 0
    assert _flip_mask_byte(M.FlowRule(), rng) == M.FlowRule()     # nothing to flip


def test_change_and_mask_a_field():
    rng = random.Random(4)
    rule = base()
    out = _change_field(rule, rng)
    assert out != rule
    assert len(out.pattern[1].spec) == 20 and out.pattern[1].mask == rule.pattern[1].mask
    out = _mask_field(rule, rng)
    assert len(out.pattern[1].mask) == 20 and out.pattern[1].spec == rule.pattern[1].spec
    assert _change_field(M.FlowRule(pattern=[M.item("END")]), rng).pattern[0].name == "END"


def test_item_list_mutations_keep_the_terminator():
    rng = random.Random(5)
    rule = base()
    dropped = _drop_item(rule, rng)
    assert len(dropped.pattern) == 3 and dropped.pattern[-1].name == "END"
    dup = _dup_item(rule, rng)
    assert len(dup.pattern) == 5 and dup.pattern[-1].name == "END"
    swapped = _swap_items(rule, rng)
    assert sorted(it.name for it in swapped.pattern) == sorted(it.name for it in rule.pattern)
    assert swapped.pattern[-1].name == "END"
    inserted = _insert_item(rule, rng)
    assert len(inserted.pattern) == 5 and inserted.pattern[-1].name == "END"
    # no body to work with
    only_end = M.FlowRule(pattern=[M.item("END")])
    assert _drop_item(only_end, rng) == only_end
    assert _swap_items(only_end, rng) == only_end


def test_resize_spec_grows_or_shrinks():
    rng = random.Random(6)
    rule = base()
    for _ in range(50):
        out = _resize_spec(rule, rng)
        sizes = [(len(it.spec), len(it.mask)) for it in out.pattern]
        assert all(a == b for a, b in sizes)
        assert sizes != [(len(it.spec), len(it.mask)) for it in rule.pattern]


def test_attr_mutation_changes_one_field():
    rng = random.Random(7)
    rule = base()
    for _ in range(20):
        out = _attr(rule, rng)
        changed = [k for k in rule.attr if out.attr[k] != rule.attr[k]]
        assert len(changed) == 1
        assert changed[0] in ("group", "priority", "ingress", "egress", "transfer")


def test_action_mutations():
    rng = random.Random(8)
    rule = base()
    kinds = set()
    for _ in range(200):
        out = _action(rule, rng)
        kinds.add((len(out.actions), tuple(a.name for a in out.actions)))
        assert M.from_blob(M.to_blob(out)) == out
    assert len(kinds) > 3


def test_terminator_mutation():
    rng = random.Random(9)
    rule = base()
    out = _terminator(rule, rng)
    assert sum(1 for it in out.pattern if it.name == "END") <= 1
    assert sum(1 for a in out.actions if a.name == "END") <= 1


def test_same_seed_same_mutations():
    rule = base()
    a, b = rule, rule
    for _ in range(30):
        a = mutate_rule(a, random.Random(11))
        b = mutate_rule(b, random.Random(11))
    assert M.to_blob(a) == M.to_blob(b)
