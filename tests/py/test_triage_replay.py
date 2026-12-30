"""Replay a case and decide whether it still shows the problem."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from pmdfuzz import proto as P
from pmdfuzz.triage import confirm, reproduces
from test_oracle_stubs import Anomaly, tx_result
from test_sched_stubs import tcp_case


class Fault(Exception):
    """Looks like pmdfuzz.sched.session.WorkerFault."""

    def __init__(self, kind: str, case_id: int):
        super().__init__(kind)
        self.kind = kind
        self.case_id = case_id


@dataclass
class Outcome:
    case: object
    tx: object = None
    rx: dict = field(default_factory=dict)


def bad(case_id: int = 1, kind: int = P.AnomalyCode.MBUF_LEAK) -> Outcome:
    return Outcome(tcp_case(case_id),
                   tx_result(case_id, 1, worker="A",
                             anomalies=[Anomaly(int(kind), 2, "3 mbufs leaked")]))


def good(case_id: int = 1) -> Outcome:
    return Outcome(tcp_case(case_id), tx_result(case_id, 1, worker="A"))


class StubSession:
    """Returns the given outcomes in turn; the last one repeats."""

    def __init__(self, *outcomes):
        self.outcomes = list(outcomes) or [good()]
        self.runs: list = []

    def run_sync(self, case, *args, **kw):
        self.runs.append(case.case_id)
        item = self.outcomes.pop(0) if len(self.outcomes) > 1 else self.outcomes[0]
        if isinstance(item, Exception):
            raise item
        return item


def test_reproduces_needs_every_run_to_show_the_problem():
    session = StubSession(bad(), bad(), bad())
    assert reproduces(session, tcp_case(1), n=3) is True
    assert len(session.runs) == 3


def test_one_clean_run_is_enough_to_say_no():
    session = StubSession(bad(), good())
    assert reproduces(session, tcp_case(1), n=3) is False
    assert len(session.runs) == 2


def test_kinds_select_what_counts():
    leak = StubSession(bad(kind=P.AnomalyCode.MBUF_LEAK))
    assert reproduces(leak, tcp_case(1), n=1, kinds={"mbuf_leak"}) is True
    assert reproduces(leak, tcp_case(1), n=1, kinds={"buffer_overrun"}) is False


def test_predicate_replaces_the_default_rule():
    session = StubSession(good())
    assert reproduces(session, tcp_case(1), n=2, predicate=lambda o: True) is True
    assert reproduces(session, tcp_case(1), n=2, predicate=lambda o: False) is False


def test_crash_and_hang_count_as_reproduced():
    session = StubSession(Fault("crash", 1))
    assert reproduces(session, tcp_case(1), n=2) is True
    assert reproduces(session, tcp_case(1), n=2, kinds={"crash"}) is True
    assert reproduces(session, tcp_case(1), n=2, kinds={"mbuf_leak"}) is False
    session = StubSession(Fault("hang", 1))
    assert reproduces(session, tcp_case(1), n=1, kinds={"hang"}) is True


def test_other_exceptions_are_not_swallowed():
    session = StubSession(ValueError("programming error"))
    with pytest.raises(ValueError):
        reproduces(session, tcp_case(1), n=1)


def test_confirm_is_reproduces_with_three_runs():
    session = StubSession(bad())
    assert confirm(session, tcp_case(1)) is True
    assert len(session.runs) == 3
