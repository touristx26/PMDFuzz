"""Tests for the seed corpus, pcap I/O and the generator command line."""

from __future__ import annotations

import random
import struct

import pytest

from pmdfuzz import proto as P, wire
from pmdfuzz.gen import cli, packet as pk, pcap, seeds
from pmdfuzz.gen import templates as T
from pmdfuzz.model import MbufMeta, check_tx, serialize
from pmdfuzz.mut.profiles import caps_from_profile, get_profile_by_name

HINIC3 = get_profile_by_name("hinic3")
CAPS = caps_from_profile(HINIC3)


@pytest.fixture(scope="module")
def corpus():
    return seeds.build_seed_corpus(CAPS, HINIC3, seed=3)


# ---- seeds ---------------------------------------------------------------------

def test_corpus_is_valid(corpus):
    assert len(corpus) > 100
    for case in corpus:
        assert case.pkts and case.role == P.Role.TX
        assert case.name
        assert case.provenance["origin"] == "seed"
        for pkt in case.pkts:
            errors = [v for v in check_tx(pkt, case.cfg) if v.severity == "error"]
            assert errors == [], (case.name, errors)
        wire.encode_batch([case])          # fits the protocol limits


def test_corpus_covers_templates_shapes_and_variants(corpus):
    shapes = {c.provenance.get("shape") for c in corpus}
    assert {"single", "split", "many", "zero"} <= shapes
    templates = {c.provenance.get("template") for c in corpus}
    assert templates == {t.name for t in T.templates_for(CAPS, HINIC3)}
    assert {"desc", "burst"} <= {c.provenance.get("variant") for c in corpus}
    # descriptor variants use valid depths with thresholds below depth - 1
    for case in corpus:
        if case.provenance.get("variant") == "desc":
            depth = case.cfg.nb_rx_desc
            assert depth in HINIC3.desc_valid
            assert case.cfg.rx_free_thresh < depth - 1
            assert case.cfg.tx_free_thresh < depth - 1


def test_corpus_is_deterministic():
    a = seeds.build_seed_corpus(CAPS, HINIC3, seed=5)
    b = seeds.build_seed_corpus(CAPS, HINIC3, seed=5)
    assert [c.with_(case_id=0) for c in a] == [c.with_(case_id=0) for c in b]


def test_corpus_without_caps_covers_every_template():
    cases = seeds.build_seed_corpus(seed=1)
    assert {c.provenance["template"] for c in cases} == set(T.TEMPLATES)


def test_corpus_shape_filter():
    cases = seeds.build_seed_corpus(CAPS, HINIC3, seed=1, shapes=("single", "split"))
    assert {c.provenance["shape"] for c in cases} == {"single", "split"}


def test_write_and_reload(tmp_path, corpus):
    paths = seeds.write_seeds(tmp_path, corpus[:20])
    assert len(paths) == 20
    for path, case in zip(paths, corpus[:20]):
        assert serialize.load(path) == case


# ---- pcap -----------------------------------------------------------------------

def test_pcap_round_trip(tmp_path):
    frames = [T.build_pkt(t, random.Random(1)).data
              for t in ("ipv4-tcp", "vxlan-ipv4-tcp", "arp", "jumbo-ipv4-tcp")]
    path = tmp_path / "a.pcap"
    pcap.write_pcap(path, frames)
    assert pcap.read_pcap(path) == frames


def test_pcap_big_endian_file(tmp_path):
    frame = b"\x00" * 60
    path = tmp_path / "be.pcap"
    with open(path, "wb") as fh:
        fh.write(struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        fh.write(struct.pack(">IIII", 1, 2, len(frame), len(frame)))
        fh.write(frame)
    assert pcap.read_pcap(path) == [frame]


def test_pcap_rejects_what_it_cannot_read(tmp_path):
    path = tmp_path / "x.pcap"
    path.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)
    with pytest.raises(ValueError, match="pcapng"):
        pcap.read_pcap(path)
    path.write_bytes(b"\x01\x02\x03\x04" + b"\x00" * 20)
    with pytest.raises(ValueError, match="magic"):
        pcap.read_pcap(path)
    path.write_bytes(b"\xd4\xc3\xb2\xa1")
    with pytest.raises(ValueError):
        pcap.read_pcap(path)
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
                     + struct.pack("<IIII", 0, 0, 100, 100) + b"\x00" * 10)
    with pytest.raises(ValueError, match="truncated"):
        pcap.read_pcap(path)
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    with pytest.raises(ValueError, match="Ethernet"):
        pcap.read_pcap(path)


def test_pkt_from_frame():
    frame = T.build_pkt("ipv4-tcp", random.Random(2)).data
    pkt = pcap.pkt_from_frame(frame)
    assert pkt.data == frame and len(pkt.segs) == 1
    assert (pkt.meta.l2_len, pkt.meta.l3_len, pkt.meta.l4_len) == (14, 20, 20)
    assert pkt.tag_off == 54 and pkt.truth.template == "pcap"
    assert pkt.meta.ol_flags == 0


def test_pkt_from_frame_pads_for_the_tag():
    frame = pk.ether() + pk.ipv4("192.0.2.1", "192.0.2.2", 6, 20) + pk.tcp(1, 2)
    pkt = pcap.pkt_from_frame(frame)
    assert len(pkt.data) == len(frame) + P.TAG_LEN
    assert pkt.data[:len(frame)] == frame and pkt.tag_off == len(frame)
    plain = pcap.pkt_from_frame(frame, tag=False)
    assert plain.data == frame and plain.tag_off is None


def test_pkt_from_frame_tunnel_and_given_metadata():
    frame = T.build_pkt("vxlan-ipv4-tcp", random.Random(2)).data
    pkt = pcap.pkt_from_frame(frame)
    assert (pkt.meta.l2_len, pkt.meta.l3_len, pkt.meta.l4_len) == (14, 20, 8)
    assert pkt.truth.outer_eth_type == 0x0800
    assert pkt.tag_off == 14 + 20 + 8 + 8 + 14 + 20 + 20
    meta = MbufMeta(ol_flags=0x1, l2_len=1)
    assert pcap.pkt_from_frame(frame, meta=meta).meta is meta


def test_pkt_from_frame_garbage():
    pkt = pcap.pkt_from_frame(b"\x00" * 5)
    assert pkt.pkt_len == 5 + P.TAG_LEN
    assert pkt.truth.template == "pcap"


# ---- command line -----------------------------------------------------------------

def test_cli_seeds_list(capsys):
    assert cli.main("seeds", ["list", "--profile", "hinic3"]) == 0
    out = capsys.readouterr().out
    assert "ipv4-tcp-tso" in out and "ipv4-udp-seg" not in out
    assert cli.main("seeds", ["list", "--profile", "none", "--json"]) == 0
    assert "ipv4-udp-seg" in capsys.readouterr().out


def test_cli_seeds_gen(tmp_path, capsys):
    assert cli.main("seeds", ["gen", "--out", str(tmp_path), "--seed", "2"]) == 0
    assert len(list(tmp_path.glob("*.json"))) > 100
    assert "wrote" in capsys.readouterr().out


def test_cli_case_new_show_validate(tmp_path, capsys):
    path = tmp_path / "c.json"
    assert cli.main("case", ["new", "--template", "ipv4-tcp-tso", "--out", str(path),
                             "--set", "nb_segs=9", "--segs", "split"]) == 0
    case = serialize.load(path)
    assert case.pkts[0].meta.nb_segs == 9 and case.pkts[0].n_segs == 2
    assert cli.main("case", ["show", str(path)]) == 0
    assert '"nb_segs": 9' in capsys.readouterr().out
    assert cli.main("case", ["show", str(path), "--wire"]) == 0
    assert len(capsys.readouterr().out.strip()) > 100
    assert cli.main("case", ["validate", str(path)]) == 0     # overrides are informational
    assert "override_nb_segs" in capsys.readouterr().out


def test_cli_case_validate_reports_errors(tmp_path, capsys):
    pkt = T.build_pkt("ipv4-tcp-cksum", random.Random(1), caps=CAPS, profile=HINIC3)
    case = T.port_cfg_for(pkt, CAPS)
    from pmdfuzz.model import Case, TxSpec
    bad = Case(case_id=1, cfg=case.with_(tx_offloads=0), pkts=(pkt,), tx=TxSpec())
    path = tmp_path / "bad.json"
    serialize.save(path, bad)
    assert cli.main("case", ["validate", str(path)]) == 1
    assert "port_offload_off" in capsys.readouterr().out


def test_cli_errors(capsys):
    assert cli.main("case", ["show", "/no/such/file.json"]) == 2
    assert cli.main("nope", []) == 2
    with pytest.raises(SystemExit):
        cli.main("case", ["new", "--set", "bogus"])
