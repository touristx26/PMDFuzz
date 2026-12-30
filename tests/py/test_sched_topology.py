"""Link groups: probe frames, role choice, connectivity probing."""

from __future__ import annotations

import random
import struct

import pytest

from pmdfuzz import proto as P
from pmdfuzz.agent import FakeHost
from pmdfuzz.model import PortCaps
from pmdfuzz.oracle import wire as W
from pmdfuzz.sched import LinkGroup, Port, ProbeResult, Session, probe_case, probe_frame
from test_sched_stubs import inventory_for


class Spec:
    def __init__(self, name="g", mode="pair"):
        self.name = name
        self.mode = mode


def port(name: str, mac: str = "00:19:e5:00:00:00") -> Port:
    return Port(name, None, None, PortCaps(pmd_name="net_hinic3", bdf=f"0000:3b:00.{name}",
                                           mac=mac))


# ---- probe frames -----------------------------------------------------------

def test_probe_frame_is_a_tagged_broadcast_udp_packet():
    frame = probe_frame(b"\x00\x19\xe5\x00\x00\x01", 7)
    assert len(frame) == 64
    assert frame[:6] == b"\xff" * 6
    assert frame[6:12] == b"\x00\x19\xe5\x00\x00\x01"
    assert frame[12:14] == b"\x08\x00"
    assert frame[14] == 0x45
    assert struct.unpack(">H", frame[16:18])[0] == 50            # 20 + 8 + 22
    assert frame[23] == 17                                        # UDP
    assert struct.unpack(">H", frame[24:26])[0] == W.ipv4_checksum(frame[14:34])
    assert struct.unpack(">H", frame[36:38])[0] == 40001          # destination port
    assert struct.unpack(">I", frame[60:64])[0] == 7              # sequence number
    # the tag (16 bytes at offset 42) does not overlap the sequence number
    assert 42 + P.TAG_LEN <= 60


def test_probe_case_sends_n_tagged_copies():
    case = probe_case(port("A"), 250)
    assert case.pkts[0].repeat == 250 and case.pkts[0].tag_off == 42
    assert case.flags & P.CASE_F_SKIP_COV
    assert case.n_copies == 250


# ---- choosing roles ---------------------------------------------------------

def test_pair_mode_picks_two_different_ports():
    group = LinkGroup(Spec(mode="pair"), [port("A"), port("B"), port("C")])
    rng = random.Random(1)
    for _ in range(50):
        tx, rx = group.choose(rng)
        assert len(rx) == 1 and rx[0] is not tx
        assert {tx.name, rx[0].name} <= {"A", "B", "C"}


def test_fanout_mode_sends_to_every_other_port():
    group = LinkGroup(Spec(mode="fanout"), [port("A"), port("B"), port("C")])
    tx, rx = group.choose(random.Random(2))
    assert len(rx) == 2 and tx not in rx
    assert {tx.name} | {p.name for p in rx} == {"A", "B", "C"}


def test_loop_mode_and_single_port_groups():
    group = LinkGroup(Spec(mode="loop"), [port("A"), port("B")])
    tx, rx = group.choose(random.Random(3))
    assert rx == [tx]
    single = LinkGroup(Spec(mode="pair"), [port("A")])
    tx, rx = single.choose(random.Random(4))
    assert tx.name == "A" and rx == [tx]


def test_group_lookup():
    group = LinkGroup(Spec(name="g1"), [port("A")])
    assert group.name == "g1" and group.mode == "pair"
    assert group.port("A").name == "A"


# ---- probe results ---------------------------------------------------------

def test_probe_result_helpers():
    result = ProbeResult(matrix={("A", "B"): (100, 100), ("A", "C"): (100, 0),
                                 ("B", "A"): (100, 90)}, sent=100, notes=["note"])
    assert result.reachable("A", "B") and not result.reachable("A", "C")
    assert not result.reachable("X", "Y")
    assert result.loss("A", "B") == 0.0
    assert result.loss("A", "C") == 1.0
    assert result.loss("B", "A") == pytest.approx(0.1)
    assert result.loss("X", "Y") == 1.0
    text = result.describe()
    assert "A -> B: 100/100 ok" in text and "A -> C: 0/100 no link" in text
    assert "B -> A: 90/100 loss" in text and "note" in text


# ---- probing through the fake agent -----------------------------------------

def test_probe_measures_the_connectivity_matrix():
    host = FakeHost(["A", "B", "C"], wire_groups=[["A", "B"], ["C"]])
    with host:
        session = Session(inventory_for(host, ports=("A", "B", "C")), "g", timeout=5.0)
        session.open()
        try:
            result = session.group.probe(50)
        finally:
            session.close()
    assert result.sent == 50
    assert result.matrix[("A", "B")] == (50, 50)
    assert result.matrix[("B", "A")] == (50, 50)
    assert result.matrix[("A", "C")] == (50, 0)
    assert result.matrix[("C", "A")] == (50, 0)
    assert any("C" in note for note in result.notes)


def test_probe_counts_losses():
    host = FakeHost(["A", "B"], loss=0.5, seed=3)
    with host:
        session = Session(inventory_for(host), "g", timeout=5.0)
        session.open()
        try:
            result = session.group.probe(200)
        finally:
            session.close()
    sent, received = result.matrix[("A", "B")]
    assert sent == 200 and 50 < received < 150
    assert result.loss("A", "B") > 0


def test_txonly_mode_has_no_receiver():
    group = LinkGroup(Spec(mode="txonly"), [port("A")])
    tx, rx = group.choose(random.Random(5))
    assert tx.name == "A" and rx == []


def test_txonly_session_runs_the_send_path_alone():
    from test_sched_stubs import tcp_case
    host = FakeHost(["A"])
    with host:
        session = Session(inventory_for(host, ports=("A",), mode="txonly"), "g", timeout=5.0)
        session.open()
        try:
            outcome = session.run_sync(tcp_case(1))
        finally:
            session.close()
    assert outcome.rx == {} and outcome.tx is not None
    assert outcome.tx.worker == "A" and outcome.tx.status == P.Status.OK
    assert outcome.tx.tx_sent == 1


def test_probe_of_a_single_port_says_so():
    host = FakeHost(["A"])
    with host:
        session = Session(inventory_for(host, ports=("A",), mode="loop"), "g", timeout=5.0)
        session.open()
        try:
            result = session.group.probe(10)
        finally:
            session.close()
    assert result.matrix == {} and result.notes
