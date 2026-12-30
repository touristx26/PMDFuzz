"""The corpus directory and crash bundles."""

from __future__ import annotations

import json
import os
import random

import pytest

from pmdfuzz.model import Case, MbufMeta, Pkt, PortCfg, Seg
from pmdfuzz.store import Corpus, CrashStore


def _case(case_id: int) -> Case:
    return Case(case_id=case_id, cfg=PortCfg(mtu=1500 + case_id),
                pkts=(Pkt(segs=(Seg(b"\x00" * (10 + case_id)),),
                          meta=MbufMeta(ol_flags=(1 << 55) | (1 << 11))),),
                name=f"case-{case_id}")


# ---- corpus -----------------------------------------------------------------

def test_add_load_and_stats(tmp_path):
    corpus = Corpus(tmp_path / "corpus")
    assert len(corpus) == 0 and corpus.load_all() == [] and corpus.sample(random.Random(1), 3) == []
    assert corpus.add(_case(1), "seed") == "1"
    assert corpus.add(_case(2), "new coverage") == "2"
    assert corpus.add(_case(3), "new coverage") == "3"
    assert len(corpus) == 3
    assert [c.case_id for c in corpus.load_all()] == [1, 2, 3]
    assert corpus.load_all()[0] == _case(1)
    assert corpus.stats() == {"cases": 3, "by_reason": {"seed": 1, "new coverage": 2}}
    entries = corpus.entries()
    assert [e["case_id"] for e in entries] == [1, 2, 3]
    assert entries[0]["reason"] == "seed" and entries[0]["energy"] == 1.0
    assert entries[0]["added"] > 0


def test_duplicates_are_ignored(tmp_path):
    corpus = Corpus(tmp_path / "corpus")
    corpus.add(_case(1), "seed")
    assert corpus.add(_case(1).with_(name="other"), "again") == "1"
    assert len(corpus) == 1 and corpus.load_all()[0].name == "case-1"
    with open(corpus.path, encoding="utf-8") as fh:
        assert len(fh.read().strip().splitlines()) == 1


def test_survives_reopening_and_a_torn_line(tmp_path):
    directory = tmp_path / "corpus"
    Corpus(directory).add(_case(1), "seed")
    with open(os.path.join(directory, "cases.jsonl"), "a", encoding="utf-8") as fh:
        fh.write('{"case_id": 2, "case": {"id": 2, "por')      # a killed writer
    reopened = Corpus(directory)
    assert len(reopened) == 1 and reopened.load_all() == [_case(1)]
    reopened.add(_case(3), "seed")
    assert len(Corpus(directory)) == 2


def test_sample_is_distinct_and_weighted(tmp_path):
    corpus = Corpus(tmp_path / "corpus")
    for case_id in range(1, 6):
        corpus.add(_case(case_id), "seed")
    rng = random.Random(5)
    for _ in range(50):
        picked = corpus.sample(rng, 3)
        assert len(picked) == 3 and len({c.case_id for c in picked}) == 3
    assert len(corpus.sample(rng, 99)) == 5
    assert corpus.sample(rng, 0) == []
    assert corpus.sample(rng, -1) == []

    # one case with a thousand times the energy almost always comes first
    corpus.set_energy(1, 1000.0)
    assert corpus.entries()[0]["energy"] == 1000.0
    rng = random.Random(0)
    firsts = [corpus.sample(rng, 1)[0].case_id for _ in range(40)]
    assert firsts.count(1) >= 36
    # and with equal energy every case shows up
    corpus.set_energy(1, 1.0)
    seen = {c.case_id for _ in range(40) for c in corpus.sample(rng, 2)}
    assert seen == {1, 2, 3, 4, 5}
    corpus.set_energy(999, 5.0)          # unknown ids are ignored


# ---- crash bundles ----------------------------------------------------------

def test_bundle_files_and_loading(tmp_path):
    store = CrashStore(tmp_path / "crashes")
    case = _case(7)
    bundle_id = store.add("crash", case, {"host": "A", "pmd": "net_hinic3"},
                          "ASAN: heap-buffer-overflow\n", {"signature": "sig-1"})
    assert bundle_id.startswith("crash-7-")
    path = os.path.join(store.directory, bundle_id)
    assert sorted(os.listdir(path)) == ["case.json", "env.json", "meta.json", "worker.log"]
    with open(os.path.join(path, "worker.log"), encoding="utf-8") as fh:
        assert fh.read().startswith("ASAN: heap-buffer-overflow")

    listed = store.list()
    assert len(listed) == 1
    assert listed[0]["id"] == bundle_id and listed[0]["kind"] == "crash"
    assert listed[0]["case_id"] == 7 and listed[0]["signature"] == "sig-1"
    assert listed[0]["path"] == path

    loaded_case, meta = store.load(bundle_id)
    assert loaded_case == case
    assert meta["env"] == {"host": "A", "pmd": "net_hinic3"}
    assert meta["log"].startswith("ASAN")
    assert meta["case_name"] == "case-7" and meta["id"] == bundle_id


def test_bundle_ids_are_unique_and_safe(tmp_path):
    store = CrashStore(tmp_path / "crashes")
    ids = [store.add("hang/timeout: bad", _case(1), {}, "", {}) for _ in range(3)]
    assert len(set(ids)) == 3
    assert all("/" not in i and ":" not in i and " " not in i for i in ids)
    assert all(os.path.isdir(os.path.join(store.directory, i)) for i in ids)
    assert [b["id"] for b in store.list()] == ids          # oldest first


def test_listing_skips_junk(tmp_path):
    store = CrashStore(tmp_path / "crashes")
    store.add("crash", _case(1), {}, "", {})
    os.makedirs(os.path.join(store.directory, "not-a-bundle"))
    with open(os.path.join(store.directory, "stray.txt"), "w", encoding="utf-8") as fh:
        fh.write("x")
    os.makedirs(os.path.join(store.directory, "broken"))
    with open(os.path.join(store.directory, "broken", "meta.json"), "w", encoding="utf-8") as fh:
        fh.write("{not json")
    assert len(store.list()) == 1


def test_loading_a_missing_bundle(tmp_path):
    store = CrashStore(tmp_path / "crashes")
    with pytest.raises(OSError):
        store.load("nope")


def test_bundle_without_env_or_log(tmp_path):
    store = CrashStore(tmp_path / "crashes")
    bundle_id = store.add("crash", _case(2), {}, "", {})
    os.remove(os.path.join(store.directory, bundle_id, "env.json"))
    os.remove(os.path.join(store.directory, bundle_id, "worker.log"))
    case, meta = store.load(bundle_id)
    assert case == _case(2) and meta["env"] == {} and meta["log"] == ""
    with open(os.path.join(store.directory, bundle_id, "meta.json"), encoding="utf-8") as fh:
        assert json.load(fh)["kind"] == "crash"
