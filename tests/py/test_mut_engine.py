"""Tests for the mutation engine and the invariants every mutator keeps."""

from __future__ import annotations

import random

import pytest

from pmdfuzz import proto as P, wire
from pmdfuzz.abi import Abi
from pmdfuzz.gen import packet as pk
from pmdfuzz.gen import seeds
from pmdfuzz.gen import templates as T
from pmdfuzz.model import Case, PortCaps, TxSpec, check_tx, serialize
from pmdfuzz.mut import (BYTES_MUTATORS, GENERIC, HINIC3, MutationEngine,
                         caps_from_profile, default_mutators, get_profile,
                         get_profile_by_name)
from pmdfuzz.mut import cli as mut_cli
from pmdfuzz.mut.base import TAG_LEN, MutContext
from pmdfuzz.mut.bytes import HeaderLen
from pmdfuzz.mut.meta import NearValid

ABI = Abi()
CAPS = caps_from_profile(HINIC3)


def ctx(seed: int = 1) -> MutContext:
    return MutContext(rng=random.Random(seed), caps=CAPS, profile=HINIC3)


def seed_case(template: str, shape="single", seed: int = 5) -> Case:
    pkt = T.build_pkt(template, random.Random(seed), caps=CAPS, profile=HINIC3,
                      segs=shape)
    return Case(case_id=1, cfg=T.port_cfg_for(pkt, CAPS), pkts=(pkt,),
                role=P.Role.TX, tx=TxSpec(), name=template)


def strip(case: Case) -> Case:
    return case.with_(case_id=0, provenance={})


@pytest.fixture(scope="module")
def corpus():
    return seeds.build_seed_corpus(CAPS, HINIC3, seed=2)


# ---- engine ---------------------------------------------------------------------

def test_engine_is_reproducible(corpus):
    a = MutationEngine(11, profile=HINIC3)
    b = MutationEngine(11, profile=HINIC3)
    outs_a = [a.mutate(c, CAPS) for c in corpus[:60]]
    outs_b = [b.mutate(c, CAPS) for c in corpus[:60]]
    assert [strip(x) for x in outs_a] == [strip(x) for x in outs_b]


def test_engine_never_changes_its_input(corpus):
    eng = MutationEngine(3, profile=HINIC3)
    for case in corpus[:40]:
        before = serialize.dumps(case)
        blob = wire.encode_batch([case])
        eng.mutate(case, CAPS)
        assert serialize.dumps(case) == before
        assert wire.encode_batch([case]) == blob


def test_engine_records_provenance(corpus):
    eng = MutationEngine(5, profile=HINIC3)
    out = eng.mutate(corpus[0], CAPS, k=3)
    prov = out.provenance
    assert prov["origin"] == "mutation"
    assert prov["parent"] == corpus[0].case_id
    assert prov["seed"] == 5
    assert prov["generation"] == 1
    assert 0 <= len(prov["mutators"]) <= 3
    assert set(prov["mutators"]) <= {m.name for m in default_mutators()}
    assert [s["mutator"] for s in prov["steps"]][-len(prov["mutators"]):] == prov["mutators"] \
        if prov["mutators"] else prov["steps"] == []
    assert out.case_id != corpus[0].case_id
    assert all(s["what"] for s in prov["steps"])


def test_engine_respects_k(corpus):
    eng = MutationEngine(9, profile=HINIC3)
    for k in (1, 2, 3):
        for case in corpus[k * 7:k * 7 + 6]:
            out = eng.mutate(case, CAPS, k=k)
            assert len(out.provenance["mutators"]) <= k


def test_engine_outputs_fit_the_protocol(corpus):
    eng = MutationEngine(13, profile=HINIC3)
    for case in corpus[:80]:
        for _ in range(3):
            out = eng.mutate(case, CAPS)
            wire.encode_batch([out])
            for pkt in out.pkts:
                assert 1 <= len(pkt.segs) <= P.MAX_SEGS
                assert len(pkt.meta.dynfields) <= P.MAX_DYN
                for seg in pkt.segs:
                    for value in (seg.data_off, seg.buf_len, seg.data_len):
                        assert value is None or 0 <= value <= 0xFFFF
                for value in pkt.meta.overrides.values():
                    assert 0 <= value <= 0xFFFF
            assert len(out.ops) <= P.MAX_OPS
            assert 0 <= out.cfg.mtu <= 0xFFFFFFFF


def test_engine_with_a_subset_and_without_caps(corpus):
    eng = MutationEngine(1, mutators=[m for m in BYTES_MUTATORS if m.name == "bit_flip"])
    out = eng.mutate(corpus[0])
    assert set(out.provenance["mutators"]) <= {"bit_flip"}
    with pytest.raises(ValueError):
        MutationEngine(1, mutators=[])


def test_engine_generations_accumulate(corpus):
    eng = MutationEngine(21, profile=HINIC3)
    case = corpus[0]
    for generation in (1, 2, 3):
        case = eng.mutate(case, CAPS, k=1)
        assert case.provenance["generation"] == generation
        assert len(case.provenance["steps"]) <= 32


# ---- near-valid -------------------------------------------------------------------

@pytest.mark.parametrize("name", ["ipv4-tcp-cksum", "ipv4-udp-cksum", "ipv4-sctp-cksum",
                                  "ipv6-tcp-cksum", "ipv4-tcp-tso", "vxlan-ipv4-tcp-tso",
                                  "vlan-insert-ipv4-tcp", "jumbo-ipv4-tcp-cksum",
                                  "ipip-ipv4-tcp-outer", "qinq-insert-ipv4-udp"])
def test_near_valid_breaks_exactly_one_requirement(name):
    case = seed_case(name)
    assert [v for v in check_tx(case.pkts[0], case.cfg) if v.severity == "error"] == []
    mut = NearValid()
    kinds = set()
    for seed in range(40):
        out = mut.mutate(case, ctx(seed))
        errors = [v for v in check_tx(out.pkts[0], out.cfg) if v.severity == "error"]
        assert len(errors) == 1, (name, seed, errors)
        kinds.add(errors[0].code)
        assert out.provenance["steps"][-1]["mutator"] == "near_valid"
        assert errors[0].code in out.provenance["steps"][-1]["what"]
    assert len(kinds) >= 2, name


def test_near_valid_leaves_an_invalid_packet_alone():
    case = seed_case("ipv4-tcp-cksum")
    broken = case.with_(cfg=case.cfg.with_(tx_offloads=0))
    assert NearValid().mutate(broken, ctx(1)) is broken


def test_near_valid_of_a_plain_packet():
    case = seed_case("ipv4-tcp", shape="split")
    out = NearValid().mutate(case, ctx(3))
    errors = [v for v in check_tx(out.pkts[0], out.cfg) if v.severity == "error"]
    assert len(errors) == 1
    assert errors[0].code in ("multi_seg_without_offload", "l2_len_mismatch",
                              "l3_len_mismatch", "l4_len_mismatch")


# ---- protected bytes -----------------------------------------------------------------

def test_byte_mutators_never_touch_the_tag(corpus):
    rng = random.Random(4)
    for case in rng.sample(corpus, 60):
        pkt = case.pkts[0]
        if pkt.tag_off is None:
            continue
        for m in BYTES_MUTATORS:
            for seed in range(6):
                out = m.mutate(case, ctx(seed * 31 + 7))
                new = out.pkts[0]
                if new.tag_off is None:
                    continue
                assert new.data[new.tag_off:new.tag_off + TAG_LEN] == \
                    pkt.data[pkt.tag_off:pkt.tag_off + TAG_LEN], (m.name, case.name)


def test_protect_l2_keeps_the_addresses():
    case = seed_case("ipv4-tcp")
    for m in BYTES_MUTATORS:
        for seed in range(10):
            c = ctx(seed)
            c.protect_l2 = True
            out = m.mutate(case, c)
            assert out.pkts[0].data[:12] == case.pkts[0].data[:12], m.name


def test_header_len_keeps_truth_consistent():
    case = seed_case("ipv4-tcp")
    mut = HeaderLen()
    changed = 0
    for seed in range(80):
        out = mut.mutate(case, ctx(seed))
        if out is case:
            continue
        changed += 1
        pkt = out.pkts[0]
        info = pk.parse_frame(pkt.data)
        tr = pkt.truth
        assert not info.truncated
        assert (tr.l2_len, tr.l3_len, tr.l4_len) == (info.l2_len, info.l3_len, info.l4_len)
        assert tr.payload_off == info.payload_off == pkt.tag_off
        assert tr.vlan_tags == info.vlan_tags
        assert (pkt.meta.l2_len, pkt.meta.l3_len, pkt.meta.l4_len) == \
            (tr.l2_len, tr.l3_len, tr.l4_len)
        assert [v for v in check_tx(pkt, out.cfg) if v.severity == "error"] == []
    assert changed >= 40


# ---- profiles -----------------------------------------------------------------------------

def test_profile_selection():
    assert get_profile(CAPS) is HINIC3
    assert get_profile(None) is GENERIC
    assert get_profile(PortCaps(pmd_name="net_ixgbe")) is GENERIC
    assert get_profile_by_name("hinic3") is HINIC3
    with pytest.raises(KeyError):
        get_profile_by_name("nope")


def test_hinic3_profile_has_the_pmd_boundaries():
    for v in (1, 2, 27, 28, 29, 37, 38, 39, 255, 256):
        assert v in HINIC3.nb_segs
    for v in (27, 28, 29, 37, 38, 39):
        assert v in HINIC3.real_segs
    for v in (0, 1, 0x3FFF, 0x4000):
        assert v in HINIC3.tso_segsz and v in HINIC3.data_len
    for v in (65535, 65536, 65537):
        assert v in HINIC3.pkt_len
    assert 127 in HINIC3.l2_len and 511 in HINIC3.l3_len and 255 in HINIC3.l4_len
    for v in (128, 16384):
        assert v in HINIC3.desc
    for v in (256, 9600):
        assert v in HINIC3.mtu
    assert len(HINIC3.devargs) == 11
    assert HINIC3.max_payload_offset == 442
    assert HINIC3.max_tso_segsz == 0x3FFF
    assert "VXLAN" in HINIC3.tx_tunnel_types and "GTP" not in HINIC3.tx_tunnel_types
    assert "QUEUE" in HINIC3.flow_actions and "IPV4" in HINIC3.flow_items
    assert HINIC3.mbuf_size == 128


def test_caps_from_profile():
    assert CAPS.pmd_name == "net_hinic3"
    assert CAPS.supports_tx(ABI.mask("tx_offload", ["TCP_TSO", "MULTI_SEGS"]))
    assert not CAPS.supports_tx(ABI.mask("tx_offload", ["UDP_TSO"]))
    assert (CAPS.min_mtu, CAPS.max_mtu) == (256, 9600)
    assert (CAPS.min_rx_desc, CAPS.max_rx_desc) == (128, 16384)


# ---- command line ------------------------------------------------------------------------------

def test_profile_cli(capsys):
    assert mut_cli.main("profile", ["hinic3"]) == 0
    assert "profile hinic3" in capsys.readouterr().out
    assert mut_cli.main("profile", ["generic", "--json"]) == 0
    import json
    data = json.loads(capsys.readouterr().out)
    assert data["name"] == "generic" and "nb_segs" in data
    assert mut_cli.main("nope", []) == 2
