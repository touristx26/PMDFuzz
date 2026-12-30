"""The Feedback facade."""

from __future__ import annotations

from dataclasses import dataclass, field

from pmdfuzz import proto as P
from pmdfuzz.feedback import Feedback
from test_oracle_stubs import Anomaly, rx_result, snap_of, tx_result


@dataclass
class Outcome:
    case: object = None
    tx: object = None
    rx: dict = field(default_factory=dict)
    tx_port: str = "A"


def test_observe_collects_every_kind_of_news():
    fb = Feedback(cov_size=64)
    tx = tx_result(1, 1, worker="A", cov=[1, 2])
    rx = rx_result(1, [snap_of(b"\x00" * 100)], worker="B",
                   cov=[5], anomalies=[Anomaly(int(P.AnomalyCode.CANARY), 2, "canary at 10")])
    obs = fb.observe(Outcome(tx=tx, rx={"B": rx}))
    assert obs.new_cov == {"A": [1, 2], "B": [5]}
    assert len(obs.new_anomalies) == 1
    assert obs.new_shapes == 1
    assert obs.new_cov_count == 3
    assert obs.interesting and obs.novelty > 0
    assert fb.total_edges() == 3


def test_second_identical_outcome_is_not_news():
    fb = Feedback(cov_size=64)
    outcome = Outcome(tx=tx_result(1, 1, worker="A", cov=[1]),
                      rx={"B": rx_result(1, [snap_of(b"\x00" * 100)], worker="B")})
    assert fb.observe(outcome).interesting
    obs = fb.observe(outcome)
    assert not obs.interesting and obs.novelty == 0.0
    assert obs.new_cov == {} and obs.new_anomalies == [] and obs.new_shapes == 0


def test_new_coverage_on_one_port_only():
    fb = Feedback(cov_size=64)
    first = Outcome(tx=tx_result(1, 1, worker="A", cov=[1, 2]))
    second = Outcome(tx=tx_result(2, 1, worker="A", cov=[2, 3]))
    assert fb.observe(first).new_cov == {"A": [1, 2]}
    assert fb.observe(second).new_cov == {"A": [3]}


def test_results_of_keys_the_sender_by_port_name():
    fb = Feedback(cov_size=64)
    tx = tx_result(1, 1, worker="whatever")
    rx = rx_result(1, [], worker="B")
    assert fb.results_of(Outcome(tx=tx, rx={"B": rx}, tx_port="A")) == {"A": tx, "B": rx}
    assert fb.results_of(Outcome(tx=None, rx={})) == {}


def test_missing_results_are_ignored():
    fb = Feedback(cov_size=64)
    assert fb.observe(Outcome(tx=None, rx={"B": None})).novelty == 0.0


def test_coverage_maps_are_per_port():
    fb = Feedback(cov_size=32)
    a, b = fb.coverage_for("A"), fb.coverage_for("B")
    assert a is fb.coverage_for("A") and a is not b
    a.update([1])
    assert b.to_bytes() == bytes(32)
    bitmaps = fb.sync_bitmaps()
    assert set(bitmaps) == {"A", "B"} and bitmaps["A"][1] == 1


def test_default_feedback_uses_the_protocol_map_size():
    fb = Feedback()
    assert fb.coverage_for("A").size == P.COV_MAP_SIZE
    assert fb.observe(Outcome()).novelty == 0.0
