"""Every finding one executed case produced."""

from __future__ import annotations

from dataclasses import dataclass, field

from pmdfuzz import proto as P
from pmdfuzz.model import PortCaps
from pmdfuzz.triage import analyze_outcome
from test_oracle_stubs import Anomaly, rx_result, tx_result
from test_sched_stubs import tcp_case


@dataclass
class Outcome:
    case: object
    tx: object = None
    rx: dict = field(default_factory=dict)
    tx_port: str = "A"


def leak(text: str = "3 mbufs leaked") -> Anomaly:
    return Anomaly(int(P.AnomalyCode.MBUF_LEAK), int(P.Severity.ERROR), text)


def test_anomalies_of_every_result_become_findings():
    case = tcp_case(1)
    tx = tx_result(1, 1, worker="A", anomalies=[leak()])
    rx = {"B": rx_result(1, [], worker="B", anomalies=[leak("5 mbufs leaked")])}
    findings = analyze_outcome(Outcome(case, tx, rx), {"A": PortCaps(), "B": PortCaps()})
    leaks = [(f.worker, f.kind) for f in findings if f.kind == "mbuf_leak"]
    assert leaks == [("A", "mbuf_leak"), ("B", "mbuf_leak")]
    assert all(f.case_id == 1 for f in findings)


def test_findings_are_deduplicated_per_worker_and_sorted_by_severity():
    case = tcp_case(1)
    tx = tx_result(1, 1, worker="A", anomalies=[
        leak("3 mbufs leaked"), leak("7 mbufs leaked"),
        Anomaly(int(P.AnomalyCode.QUEUE_OFF), int(P.Severity.WARN), "tx queue 0 off")])
    findings = analyze_outcome(Outcome(case, tx, {}), {"A": PortCaps()})
    assert [f.kind for f in findings] == ["mbuf_leak", "queue_off"]
    assert [f.severity for f in findings] == ["error", "warn"]


def test_sender_receiver_differences_are_included():
    case = tcp_case(1)
    tx = tx_result(1, 1, worker="A")
    findings = analyze_outcome(Outcome(case, tx, {"B": rx_result(1, [], worker="B")}), {})
    assert [f.kind for f in findings] == ["rx_missing_frame"]


def test_two_receivers_are_compared_with_each_other():
    from pmdfuzz.oracle import wire as W
    from test_oracle_diff import snap, tagged
    case = tcp_case(1)
    tx = tx_result(1, 1, worker="A")
    frame = W.predict_wire_ex(case.pkts[0], case.cfg).frames[0].data
    a = rx_result(1, [snap(tagged(frame, 1, 0, 54))], worker="B")    # saw the frame
    b = rx_result(1, [], worker="C")                                 # saw nothing
    findings = analyze_outcome(Outcome(case, tx, {"B": a, "C": b}), {})
    assert [f.kind for f in findings] == ["rx_missing_frame", "rx_disagreement"]
    assert findings[0].worker == "C" and findings[1].evidence["other"] == "C"
    # two receivers that agree raise nothing
    c = rx_result(1, [snap(tagged(frame, 1, 0, 54))], worker="C")
    assert analyze_outcome(Outcome(case, tx, {"B": a, "C": c}), {}) == []


def test_clean_outcome_has_no_findings():
    from pmdfuzz.oracle import wire as W
    from test_oracle_diff import snap, tagged
    case = tcp_case(1)
    frame = W.predict_wire_ex(case.pkts[0], case.cfg).frames[0].data
    tx = tx_result(1, 1, worker="A")
    rx = {"B": rx_result(1, [snap(tagged(frame, 1, 0, 54))], worker="B")}
    assert analyze_outcome(Outcome(case, tx, rx), {}) == []


def test_case_can_be_passed_explicitly():
    tx = tx_result(9, 1, worker="A", anomalies=[leak()])
    findings = analyze_outcome(Outcome(tcp_case(1), tx, {}), {}, case=tcp_case(9))
    assert findings and findings[0].case_id == 9
