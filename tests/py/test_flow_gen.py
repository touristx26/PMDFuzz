"""Random rte_flow rules."""

from __future__ import annotations

import random
from dataclasses import dataclass

from pmdfuzz.flow import model as M
from pmdfuzz.flow.gen import TEMPLATES, random_rule


@dataclass
class Profile:
    flow_items: list
    flow_actions: list


def unsupported_items(rule) -> list:
    return [it.name for it in rule.pattern if it.name not in M.HINIC3_ITEMS]


def unsupported_actions(rule) -> list:
    return [ac.name for ac in rule.actions if ac.name not in M.HINIC3_ACTIONS]


def test_templates_use_what_hinic3_implements():
    for layers in TEMPLATES:
        assert set(layers) <= set(M.HINIC3_ITEMS), layers


def test_valid_rules_are_well_formed():
    rng = random.Random(1)
    for _ in range(500):
        rule = random_rule(rng)
        assert rule.pattern[-1].name == "END"
        assert rule.actions[-1].name == "END"
        assert rule.actions[0].name in ("QUEUE", "RSS", "DROP")
        for it in rule.pattern:
            if it.name in M.ITEM_LAYOUT and not it.wildcard:
                assert len(it.spec) == M.item_size(it.name)
                assert len(it.mask) == M.item_size(it.name)
        assert sum(rule.attr[k] for k in ("ingress", "egress", "transfer")) >= 1
        assert M.from_blob(M.to_blob(rule)) == rule


def test_valid_rules_mostly_use_hinic3_types():
    rng = random.Random(2)
    rules = [random_rule(rng) for _ in range(2000)]
    with_unsupported = [r for r in rules if unsupported_items(r) or unsupported_actions(r)]
    assert 0 < len(with_unsupported) < len(rules) * 0.15
    for rule in with_unsupported:                  # exactly one odd entry, structure intact
        assert len(unsupported_items(rule)) + len(unsupported_actions(rule)) == 1
        assert rule.pattern[-1].name == "END" and rule.actions[-1].name == "END"


def test_invalid_rules_are_noise_but_still_serializable():
    rng = random.Random(3)
    terminators = 0
    for _ in range(500):
        rule = random_rule(rng, valid=False)
        assert M.from_blob(M.to_blob(rule)) == rule
        if rule.pattern and rule.pattern[-1].name == "END":
            terminators += 1
        if rule.actions and rule.actions[-1].name == "END":
            terminators += 1
    assert 0 < terminators < 1000                     # some have them, some do not


def test_profile_limits_the_rules():
    profile = Profile(flow_items=["ETH", "IPV4", "END"], flow_actions=["DROP", "END"])
    rng = random.Random(4)
    rules = [random_rule(rng, profile=profile) for _ in range(400)]
    allowed_items, allowed_actions = {"ETH", "IPV4", "END"}, {"DROP", "END"}

    def within(rule):
        return (all(it.name in allowed_items for it in rule.pattern)
                and all(ac.name in allowed_actions for ac in rule.actions))

    clean = [r for r in rules if within(r)]
    assert len(clean) > len(rules) * 0.85           # the odd type stays rare
    assert len(clean) < len(rules)                  # but it does appear
    used_items = {it.name for r in clean for it in r.pattern}
    used_actions = {ac.name for r in clean for ac in r.actions}
    assert used_items == {"ETH", "IPV4", "END"}
    assert used_actions == {"DROP", "END"}
    for rule in clean:
        assert [it.name for it in rule.pattern] in (["ETH", "END"], ["ETH", "IPV4", "END"])


def test_profile_without_a_fitting_template():
    profile = Profile(flow_items=["IPV4", "END"], flow_actions=["VOID", "END"])
    rule = random_rule(random.Random(5), profile=profile)
    assert [it.name for it in rule.pattern] == ["IPV4", "END"]
    assert [ac.name for ac in rule.actions] == ["VOID", "END"]


def test_same_seed_same_rules():
    rng_a, rng_b = random.Random(7), random.Random(7)
    a = [random_rule(rng_a) for _ in range(20)]
    b = [random_rule(rng_b) for _ in range(20)]
    assert a == b
    assert len({M.to_blob(r) for r in a}) > 15


def test_specs_are_plausible():
    rng = random.Random(5)
    seen_ports = set()
    for _ in range(200):
        rule = random_rule(rng)
        for it in rule.pattern:
            if it.name == "ETH" and not it.wildcard:
                fields = M.unpack_fields(M.ITEM_LAYOUT["ETH"], it.spec)
                assert fields["type"] in (0x0800, 0x86DD, 0x8100, 0x88A8)
                assert fields["has_vlan"] == 0
            if it.name in ("TCP", "UDP") and not it.wildcard:
                fields = M.unpack_fields(M.ITEM_LAYOUT[it.name], it.spec)
                seen_ports.add(fields["dst_port"])
    assert {80, 443, 53, 4789} <= seen_ports
