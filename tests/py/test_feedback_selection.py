"""Seed selection."""

from __future__ import annotations

import random
from collections import Counter

from pmdfuzz.feedback import SeedSelector
from pmdfuzz.model import Case


def case(i: int) -> Case:
    return Case(case_id=i, name=f"case-{i}")


def test_empty_selector_returns_none():
    assert SeedSelector().pick(random.Random(1)) is None
    assert len(SeedSelector()) == 0


def test_only_positive_novelty_is_kept():
    sel = SeedSelector()
    sel.add(case(1), 0.0)
    sel.add(case(2), -3.0)
    assert len(sel) == 0
    sel.add(case(3), 0.5)
    assert len(sel) == 1 and 3 in sel and 1 not in sel


def test_pick_returns_a_case_and_counts_it():
    sel = SeedSelector()
    sel.add(case(1), 1.0)
    picked = sel.pick(random.Random(7))
    assert picked.case_id == 1
    assert sel.times_picked(1) == 1 and sel.energy(1) == 1.0
    assert sel.energy(99) == 0.0 and sel.times_picked(99) == 0


def test_energy_decides_the_odds():
    sel = SeedSelector()
    sel.add(case(1), 1.0)
    sel.add(case(2), 9.0)
    rng = random.Random(12345)
    counts = Counter(sel.pick(rng).case_id for _ in range(2000))
    assert counts[2] > counts[1] * 2          # 9:1 energy, tempered by the decay
    # a case that keeps being picked loses weight
    hot = sel.pick(rng)
    for _ in range(50):
        sel.pick(rng)
    assert sel.times_picked(hot.case_id) > 5


def test_same_seed_same_sequence():
    def run():
        sel = SeedSelector()
        for i in range(5):
            sel.add(case(i), i + 1.0)
        rng = random.Random(99)
        return [sel.pick(rng).case_id for _ in range(50)]
    assert run() == run()


def test_size_limit_drops_the_oldest():
    sel = SeedSelector(max_size=3)
    for i in range(5):
        sel.add(case(i), 1.0)
    assert len(sel) == 3
    assert [c.case_id for c in sel.cases()] == [2, 3, 4]
    assert 0 not in sel


def test_readding_a_case_refreshes_it():
    sel = SeedSelector()
    sel.add(case(1), 1.0)
    sel.pick(random.Random(1))
    sel.add(case(1), 5.0)
    assert len(sel) == 1 and sel.energy(1) == 5.0 and sel.times_picked(1) == 1
