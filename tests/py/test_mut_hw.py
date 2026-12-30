"""Descriptor seeds and mutators for the receive path of a mock port."""

from __future__ import annotations

import random
from dataclasses import replace
from types import SimpleNamespace

import pytest

from pmdfuzz import proto as P
from pmdfuzz.abi import Abi
from pmdfuzz.mock import cases as MC
from pmdfuzz.mock import cqe as C
from pmdfuzz.mock import gen as G
from pmdfuzz.model import Case, PortCaps, PortCfg, Pkt, Seg, MbufMeta
from pmdfuzz.mut import (BYTES_MUTATORS, CONFIG_MUTATORS, HW_MUTATORS, META_MUTATORS,
                         MutContext, MutationEngine, SEQ_MUTATORS, TOPO_MUTATORS,
                         applicable, mock_mutators)
from pmdfuzz.mut.hw import MAX_ENTRIES


def caps() -> PortCaps:
    abi = Abi()
    return PortCaps(pmd_name="net_hinic3", flags=P.WF_MOCK | P.WF_HAS_INJECT,
                    data_room_size=2048, headroom=128,
                    rx_offload_capa=abi.mask("rx_offload", ["SCATTER", "TCP_LRO",
                                                            "IPV4_CKSUM", "TCP_CKSUM",
                                                            "UDP_CKSUM", "VLAN_STRIP",
                                                            "RSS_HASH"]))


def ctx(seed: int = 1, form: str | None = C.FORM_SEPARATE) -> MutContext:
    return MutContext(rng=random.Random(seed), caps=caps(), form=form)


def tx_case() -> Case:
    return Case(case_id=1, pkts=(Pkt(segs=(Seg(b"\x00" * 64),), meta=MbufMeta(l2_len=14)),))


# ---- seeds ------------------------------------------------------------------

@pytest.mark.parametrize("form", C.FORMS)
def test_inject_seeds_are_inject_cases(form):
    seeds = MC.inject_seeds(form, caps())
    assert len(seeds) > 20
    for case in seeds:
        assert case.role == P.Role.INJECT and case.pkts == ()
        assert case.hw and len(case.hw) <= MC.MAX_ENTRIES + 1        # + the fill pattern
        entries = [h for h in case.hw if h.kind == P.HwKind.CQE]
        assert entries
        for hw in entries:
            # every entry parses in its own layout, whatever its byte count
            assert C.unpack(hw.data, form).form == form
        assert case.provenance["kind"] == "inject"
    assert any(c.name == "inject/not_done" for c in seeds)
    assert any(c.hw_flags & P.HW_F_VERBATIM for c in seeds)
    assert len({c.case_id for c in seeds}) == len(seeds)


def test_checksum_entries_share_cases():
    seeds = MC.inject_seeds(C.FORM_SEPARATE, caps())
    # the ring layout has 1032 checksum-status entries; a thousand seed cases
    # of one entry each would drown the rest
    assert len(seeds) < 200
    csum = [c for c in seeds if "/csum" in c.name]
    assert csum and all(len(c.hw) <= MC.CHECKSUM_PER_CASE + 1 for c in csum)


def test_scatter_and_lro_entries_get_the_configuration_they_need():
    abi = caps().abi
    seeds = MC.inject_seeds(C.FORM_SEPARATE, caps())
    scatter = [c for c in seeds if c.name.startswith("inject/scatter_")]
    lro = [c for c in seeds if c.name.startswith("inject/lro_")]
    assert scatter and lro
    for case in scatter:
        assert case.cfg.rx_offloads & abi.rx_offload["SCATTER"]
    for case in lro:
        assert case.cfg.rx_offloads & abi.rx_offload["TCP_LRO"]
        assert case.cfg.max_lro_pkt_size > 0


def test_rx_buf_len_follows_the_pool():
    assert MC.rx_buf_len(caps()) == 2048 - 128
    assert MC.rx_buf_len(None) == G.DEFAULT_BUF_LEN
    assert MC.rx_buf_len(PortCaps(data_room_size=128, headroom=128)) == G.DEFAULT_BUF_LEN


def test_inject_seeds_are_deterministic():
    a = MC.inject_seeds(C.FORM_COMPACT, caps(), seed=5)
    b = MC.inject_seeds(C.FORM_COMPACT, caps(), seed=5)
    assert [c.hw for c in a] == [c.hw for c in b]


# ---- mutators ---------------------------------------------------------------

@pytest.mark.parametrize("mutator", HW_MUTATORS, ids=lambda m: m.name)
def test_hw_mutators_change_descriptors_and_keep_the_input(mutator):
    seeds = MC.inject_seeds(C.FORM_SEPARATE, caps())
    changed = 0
    for i, seed in enumerate(seeds):
        before = seed
        out = mutator.mutate(seed, ctx(i))
        assert out is not seed and before.hw == seed.hw
        assert out.role == P.Role.INJECT and out.pkts == ()
        assert len([h for h in out.hw if h.kind == P.HwKind.CQE]) <= MAX_ENTRIES
        assert out.provenance["steps"][-1]["mutator"] == mutator.name
        if out.hw != seed.hw or out.hw_flags != seed.hw_flags:
            changed += 1
    assert changed > len(seeds) // 4


@pytest.mark.parametrize("mutator", HW_MUTATORS, ids=lambda m: m.name)
def test_hw_mutators_leave_a_case_without_descriptors_alone(mutator):
    case = tx_case()
    assert mutator.mutate(case, ctx()) is case
    assert applicable(mutator, case) is False


def test_hw_mutators_survive_every_entry_form():
    for form in C.FORMS:
        seeds = MC.inject_seeds(form, caps())
        for i, seed in enumerate(seeds):
            for mutator in HW_MUTATORS:
                mutator.mutate(seed, ctx(i, form))


def test_field_mutation_without_a_form_falls_back_to_raw_bytes():
    seed = MC.inject_seeds(C.FORM_SEPARATE, caps())[0]
    out = HW_MUTATORS[0].mutate(seed, ctx(form=None))
    assert out.hw != seed.hw
    assert len(out.hw[0].data) == len(seed.hw[0].data)


# ---- engine -----------------------------------------------------------------

def test_applicable_selects_by_case_content():
    tx, inject = tx_case(), MC.inject_seeds()[0]
    for m in META_MUTATORS + TOPO_MUTATORS + BYTES_MUTATORS:
        assert applicable(m, tx) and not applicable(m, inject)
    for m in CONFIG_MUTATORS + SEQ_MUTATORS:
        assert applicable(m, tx) and applicable(m, inject)
    for m in HW_MUTATORS:
        assert applicable(m, inject) and not applicable(m, tx)
    # a mutator that says what it needs is taken at its word
    assert applicable(SimpleNamespace(needs="hw"), inject)
    assert not applicable(SimpleNamespace(needs="hw"), tx)
    assert applicable(SimpleNamespace(needs="any"), tx)


def test_packet_cases_are_unaffected_by_the_descriptor_mutators():
    case = tx_case()
    for seed in range(40):
        plain = MutationEngine(seed).mutate(case)
        with_hw = MutationEngine(seed, mutators=mock_mutators()).mutate(case)
        assert replace(plain, case_id=0) == replace(with_hw, case_id=0)


def test_inject_cases_are_mostly_mutated_in_their_descriptors():
    seed = MC.inject_seeds(C.FORM_SEPARATE, caps())[0]
    engine = MutationEngine(7, mutators=mock_mutators())
    changed = 0
    for _ in range(500):
        out = engine.mutate(seed, caps=caps(), form=C.FORM_SEPARATE)
        if out.hw != seed.hw or out.hw_flags != seed.hw_flags:
            changed += 1
    assert changed > 350


def test_engine_is_reproducible_for_inject_cases():
    seed = MC.inject_seeds(C.FORM_COMPACT, caps())[1]
    a = MutationEngine(11, mutators=mock_mutators())
    b = MutationEngine(11, mutators=mock_mutators())
    for _ in range(50):
        x = a.mutate(seed, caps=caps(), form=C.FORM_COMPACT)
        y = b.mutate(seed, caps=caps(), form=C.FORM_COMPACT)
        assert replace(x, case_id=0) == replace(y, case_id=0)
