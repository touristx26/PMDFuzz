"""Delta debugging over a case."""

from __future__ import annotations

from dataclasses import dataclass, field

from pmdfuzz import proto as P
from pmdfuzz.model import (Case, DynField, MbufMeta, Pkt, PortCfg, Seg, TxSpec, make_op)
from pmdfuzz.triage import minimize
from test_oracle_stubs import Anomaly, tx_result
from test_sched_stubs import tcp_case

NEEDED_LEN = 4242


@dataclass
class Outcome:
    case: object
    tx: object = None
    rx: dict = field(default_factory=dict)


def wanted(case: Case) -> bool:
    """The synthetic bug: needs one particular op and one forced packet length."""
    has_op = any(op.opcode == P.Opcode.MTU_SET for op in case.ops)
    has_len = any(pkt.meta.pkt_len == NEEDED_LEN for pkt in case.pkts)
    return has_op and has_len


class PredicateSession:
    """Shows the problem exactly when ``wanted(case)`` holds."""

    def __init__(self):
        self.runs: list = []

    def run_sync(self, case, *args, **kw):
        self.runs.append(case.case_id)
        anomalies = [Anomaly(int(P.AnomalyCode.MBUF_LEAK), 2, "leak")] if wanted(case) else []
        return Outcome(case, tx_result(case.case_id, 1, worker="A", anomalies=anomalies))


def fat_case() -> Case:
    payload = b"A" * 400
    first = Pkt(
        segs=(Seg(b"\x00" * 60, data_off=64), Seg(b""), Seg(payload, data_len=len(payload))),
        meta=MbufMeta(l2_len=14, l3_len=20, l4_len=20, ol_flags=0xD0000000000000,
                      tso_segsz=1460, vlan_tci=100, pkt_len=NEEDED_LEN, nb_segs=9,
                      refcnt=2, dynfields=(DynField(88, 8, 1),)),
        topology=P.Topology.CLONE, repeat=3, tag_off=54, clone_count=2)
    second = Pkt(segs=(Seg(b"\x11" * 200),), meta=MbufMeta(ol_flags=0x1000), tag_off=42)
    from pmdfuzz.model import HwDesc
    return Case(
        case_id=5, cfg=PortCfg(mtu=9000, tx_offloads=0x3F, rx_offloads=0x7, nb_rx_q=4,
                               nb_tx_q=4, rss_hf=0x1F, max_lro_pkt_size=4096),
        pkts=(first, second),
        ops=(make_op("DEV_START"), make_op("MTU_SET", 1500), make_op("NOP")),
        hw=(HwDesc(data=b"\x01" * 64), HwDesc(data=b"\x02" * 32)),
        tx=TxSpec(queue=2, cycles=2, gap_us=10, drain_us=5000, flags=1),
        name="fat")


def test_minimize_keeps_only_what_the_bug_needs():
    session = PredicateSession()
    small = minimize(session, fat_case(), n=1, max_steps=500)
    assert wanted(small)
    assert small.case_id == 5 and small.name == "fat"
    assert [op.opcode for op in small.ops] == [P.Opcode.MTU_SET]
    assert len(small.pkts) == 1
    pkt = small.pkts[0]
    assert pkt.meta.pkt_len == NEEDED_LEN
    assert pkt.n_segs == 1 and pkt.meta.nb_segs is None and pkt.meta.refcnt is None
    assert pkt.meta.ol_flags == 0 and pkt.meta.dynfields == ()
    assert pkt.topology == P.Topology.DIRECT and pkt.repeat == 1 and pkt.clone_count == 0
    assert pkt.tag_off is None and pkt.pkt_len <= 60
    assert small.hw == ()
    assert small.tx == TxSpec(queue=0, cycles=1, gap_us=0, drain_us=0, flags=0)
    assert small.cfg == PortCfg()


def test_minimize_respects_the_step_budget():
    session = PredicateSession()
    minimize(session, fat_case(), n=1, max_steps=5)
    assert len(session.runs) <= 5


def test_case_that_does_not_reproduce_is_returned_unchanged():
    session = PredicateSession()
    case = tcp_case(9)                       # no ops, no forced length
    assert minimize(session, case, n=1) == case
    assert len(session.runs) == 1


def test_already_minimal_case_stays_the_same():
    session = PredicateSession()
    pkt = Pkt(segs=(Seg(b"\x00" * 20),), meta=MbufMeta(pkt_len=NEEDED_LEN))
    case = Case(case_id=1, pkts=(pkt,), ops=(make_op("MTU_SET", 1500),))
    small = minimize(session, case, n=1)
    assert wanted(small)
    assert len(small.ops) == 1 and len(small.pkts) == 1
    assert small.pkts[0].meta.pkt_len == NEEDED_LEN
