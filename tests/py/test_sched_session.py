"""Session: running cases against the fake agent."""

from __future__ import annotations

import pytest

from pmdfuzz import proto as P
from pmdfuzz.agent import FakeHost
from pmdfuzz.feedback import Feedback
from pmdfuzz.model import PortCfg, make_op
from pmdfuzz.sched import Session, WorkerFault
from pmdfuzz.triage import analyze_outcome
from test_sched_stubs import inventory_for, tcp_case, tso_case


def open_session(host, ports=("A", "B"), mode="pair", **kw):
    session = Session(inventory_for(host, ports=ports, mode=mode), "g", timeout=5.0, **kw)
    session.open()
    return session


# ---- lifecycle -------------------------------------------------------------

def test_open_reports_capabilities():
    host = FakeHost(["A", "B"])
    with host:
        session = open_session(host)
        try:
            assert set(session.ports) == {"A", "B"}
            assert session.caps_of()["A"].pmd_name == "net_hinic3"
            assert session.caps_of()["B"].bdf == "0000:3b:00.1"
            assert session.group.mode == "pair"
            assert session.tag_key != 0
        finally:
            session.close()


def test_running_before_open_is_an_error():
    host = FakeHost(["A"])
    with host:
        session = Session(inventory_for(host, ports=("A",), mode="loop"), "g")
        with pytest.raises(RuntimeError):
            session.run_sync(tcp_case(1))


def test_unknown_group():
    host = FakeHost(["A"])
    with host:
        session = Session(inventory_for(host, ports=("A",), mode="loop"), "nope")
        with pytest.raises(KeyError):
            session.open()


# ---- sync mode -------------------------------------------------------------

def test_run_sync_sends_and_receives():
    host = FakeHost(["A", "B"])
    with host:
        session = open_session(host)
        try:
            case = tcp_case(101)
            out = session.run_sync(case, session.ports["A"], [session.ports["B"]])
            assert out.case is case and out.tx_port == "A"
            assert out.tx.worker == "A" and out.tx.tx_sent == 1
            assert set(out.rx) == {"B"}
            snaps = out.rx["B"].rx
            assert len(snaps) == 1
            assert (snaps[0].tag_case, snaps[0].tag_seq, snaps[0].tag_off) == (101, 0, 54)
            assert snaps[0].payload is not None and snaps[0].payload_len == 94
            assert out.duration_us >= 0
            assert set(out.results()) == {"A", "B"}
            assert analyze_outcome(out, session.caps_of()) == []
        finally:
            session.close()


def test_run_sync_picks_roles_from_the_group():
    host = FakeHost(["A", "B"])
    with host:
        session = open_session(host)
        try:
            for i in range(6):
                out = session.run_sync(tcp_case(200 + i))
                assert out.tx_port in ("A", "B")
                assert set(out.rx) == {("B" if out.tx_port == "A" else "A")}
                assert analyze_outcome(out, session.caps_of()) == []
        finally:
            session.close()


def test_run_sync_without_capture():
    host = FakeHost(["A", "B"])
    with host:
        session = open_session(host, capture=False)
        try:
            out = session.run_sync(tcp_case(300), session.ports["A"], [session.ports["B"]])
            assert out.rx["B"].rx[0].payload is None
        finally:
            session.close()


def test_loop_mode_keeps_both_directions_in_one_result():
    host = FakeHost(["A"])
    with host:
        session = open_session(host, ports=("A",), mode="loop")
        try:
            out = session.run_sync(tcp_case(400))
            assert out.rx == {} and out.tx_port == "A"
            assert len(out.tx.rx) == 1 and out.tx.rx[0].tag_case == 400
            assert analyze_outcome(out, session.caps_of()) == []
        finally:
            session.close()


def test_fanout_delivers_to_every_receiver():
    host = FakeHost(["A", "B", "C"])
    with host:
        session = open_session(host, ports=("A", "B", "C"), mode="fanout")
        try:
            out = session.run_sync(tcp_case(500))
            assert set(out.rx) == ({"B", "C"} if out.tx_port == "A" else
                                   {"A", "C"} if out.tx_port == "B" else {"A", "B"})
            for result in out.rx.values():
                assert len(result.rx) == 1
            assert analyze_outcome(out, session.caps_of()) == []
        finally:
            session.close()


def test_operations_run_on_the_sender_only():
    host = FakeHost(["A", "B"])
    with host:
        session = open_session(host)
        try:
            case = tcp_case(600)
            case = case.with_(ops=(make_op("MTU_SET", 1500),))
            out = session.run_sync(case, session.ports["A"], [session.ports["B"]])
            assert [op.opcode for op in out.tx.ops] == [P.Opcode.MTU_SET]
            assert out.rx["B"].ops == []
        finally:
            session.close()


# ---- batch mode ------------------------------------------------------------

def test_run_batch_returns_one_outcome_per_case():
    host = FakeHost(["A", "B"])
    with host:
        session = open_session(host)
        try:
            cases = [tcp_case(700 + i) for i in range(5)]
            outs = session.run_batch(cases, session.ports["A"], [session.ports["B"]])
            assert [o.case.case_id for o in outs] == [700 + i for i in range(5)]
            for o in outs:
                assert o.tx.tx_sent == 1
                assert len(o.rx["B"].rx) == 1 and o.rx["B"].rx[0].tag_case == o.case.case_id
                assert analyze_outcome(o, session.caps_of()) == []
        finally:
            session.close()


def test_batch_attributes_tso_segments_to_their_case():
    host = FakeHost(["A", "B"])
    with host:
        session = open_session(host)
        try:
            cases = [tso_case(800, segsz=40), tcp_case(801)]
            outs = session.run_batch(cases, session.ports["A"], [session.ports["B"]])
            tso_snaps = outs[0].rx["B"].rx
            assert len(tso_snaps) == 3                      # all three segments are ours
            assert [s.tag_case for s in tso_snaps] == [800, 0, 0]   # only the first is tagged
            assert tso_snaps[0].tag_off == 54 and tso_snaps[1].tag_off is None
            assert len(outs[1].rx["B"].rx) == 1            # and nothing leaked into the next
            assert outs[1].rx["B"].rx[0].tag_case == 801
        finally:
            session.close()


def test_batch_splits_cases_with_different_configurations():
    host = FakeHost(["A", "B"])
    with host:
        session = open_session(host)
        try:
            cases = [tcp_case(900), tcp_case(901, cfg=PortCfg(mtu=9000)), tcp_case(902)]
            outs = session.run_batch(cases, session.ports["A"], [session.ports["B"]])
            assert [o.case.case_id for o in outs] == [900, 901, 902]
            assert all(len(o.rx["B"].rx) == 1 for o in outs)
            assert all(analyze_outcome(o, session.caps_of()) == [] for o in outs)
        finally:
            session.close()


def _count_sync(session, monkeypatch):
    calls = []
    original = session.run_sync

    def spy(case, tx=None, rx=None):
        calls.append(case.case_id)
        return original(case, tx, rx)

    monkeypatch.setattr(session, "run_sync", spy)
    return calls


def test_batch_reruns_a_lone_suspect_alone(monkeypatch):
    def anomaly(case, worker):
        return int(P.AnomalyCode.MBUF_LEAK) if case.case_id == 702 else None

    host = FakeHost(["A", "B"], anomaly=anomaly)
    with host:
        session = open_session(host)
        try:
            calls = _count_sync(session, monkeypatch)
            cases = [tcp_case(700 + i) for i in range(4)]
            outs = session.run_batch(cases, session.ports["A"], [session.ports["B"]])
            assert calls == [702]
            assert [o.case.case_id for o in outs] == [700, 701, 702, 703]
            kinds = [{f.kind for f in analyze_outcome(o, session.caps_of())} for o in outs]
            assert kinds == [set(), set(), {"mbuf_leak"}, set()]
        finally:
            session.close()


def test_batch_bisects_when_every_case_is_suspicious(monkeypatch):
    host = FakeHost(["A", "B"], anomaly=int(P.AnomalyCode.MBUF_LEAK))
    with host:
        session = open_session(host)
        try:
            calls = _count_sync(session, monkeypatch)
            cases = [tcp_case(710 + i) for i in range(4)]
            outs = session.run_batch(cases, session.ports["A"], [session.ports["B"]])
            assert sorted(calls) == [710, 711, 712, 713]
            assert [o.case.case_id for o in outs] == [710, 711, 712, 713]
            assert all(any(f.kind == "mbuf_leak"
                           for f in analyze_outcome(o, session.caps_of())) for o in outs)
        finally:
            session.close()


def test_single_case_batch_is_run_in_sync_mode():
    host = FakeHost(["A", "B"])
    with host:
        session = open_session(host)
        try:
            outs = session.run_batch([tcp_case(720)], session.ports["A"], [session.ports["B"]])
            assert len(outs) == 1 and outs[0].tx.tx_sent == 1
            assert session.run_batch([]) == []
        finally:
            session.close()


# ---- faults ----------------------------------------------------------------

def test_crash_becomes_a_worker_fault_and_the_port_comes_back():
    host = FakeHost(["A", "B"], crash_at=555)
    with host:
        session = open_session(host)
        try:
            with pytest.raises(WorkerFault) as exc:
                session.run_sync(tcp_case(555), session.ports["A"], [session.ports["B"]])
            fault = exc.value
            assert (fault.kind, fault.case_id, fault.port) == ("crash", 555, "A")
            assert "crash" in fault.text
            assert any(e.code == P.EventCode.WORKER_CRASH for e in session.events)
            # the receiver that was armed for the same case died too
            done = session.recover_all()
            assert done == ["A: reconnect", "B: reconnect"]
            out = session.run_sync(tcp_case(556), session.ports["A"], [session.ports["B"]])
            assert out.tx.tx_sent == 1 and len(out.rx["B"].rx) == 1
        finally:
            session.close()


def test_hang_becomes_a_worker_fault():
    host = FakeHost(["A", "B"], hang_at=557, hang_restart_delay=0.05)
    with host:
        session = open_session(host)
        try:
            with pytest.raises(WorkerFault) as exc:
                session.run_sync(tcp_case(557), session.ports["A"], [session.ports["B"]])
            assert exc.value.kind == "hang" and exc.value.case_id == 557
            assert len(session.recover_all()) == 2
            out = session.run_sync(tcp_case(558), session.ports["A"], [session.ports["B"]])
            assert out.tx.tx_sent == 1
        finally:
            session.close()


def test_crash_in_a_batch_reports_the_case_and_what_was_left():
    host = FakeHost(["A", "B"], crash_at=802)
    with host:
        session = open_session(host)
        try:
            cases = [tcp_case(800 + i) for i in range(4)]
            with pytest.raises(WorkerFault) as exc:
                session.run_batch(cases, session.ports["A"], [session.ports["B"]])
            assert exc.value.kind == "crash" and exc.value.case_id == 802
            assert [c.case_id for c in exc.value.remaining] == [800, 801, 802, 803]
        finally:
            session.close()


def test_ended_worker_session_is_reopened():
    host = FakeHost(["A", "B"], crash_at=560, crash_restart_delay=None)
    with host:
        session = open_session(host)
        try:
            with pytest.raises(WorkerFault) as exc:
                session.run_sync(tcp_case(560), session.ports["A"], [session.ports["B"]])
            assert exc.value.kind in ("crash", "lost")
            # the supervisor does not restart the worker and ends the session;
            # the console opens a new one for the same port
            assert session.recover_all() == ["A: reconnect", "B: reconnect"]
            out = session.run_sync(tcp_case(561), session.ports["A"], [session.ports["B"]])
            assert out.tx.tx_sent == 1 and len(out.rx["B"].rx) == 1
        finally:
            session.close()


def test_agent_that_is_gone_cannot_be_recovered():
    host = FakeHost(["A", "B"])
    session = open_session(host)
    host.stop()
    with pytest.raises(WorkerFault) as exc:
        session.run_sync(tcp_case(570), session.ports["A"], [session.ports["B"]])
    assert exc.value.kind == "lost"
    action = session.recover("A", wait=False)
    assert "failed" in action
    session.close()


def test_connection_loss_is_a_fault():
    host = FakeHost(["A", "B"])
    session = open_session(host)
    host.stop()                                   # the agent goes away
    with pytest.raises(WorkerFault) as exc:
        session.run_sync(tcp_case(570), session.ports["A"], [session.ports["B"]])
    assert exc.value.kind == "lost" and exc.value.case_id == 570
    session.close()


def test_repeated_faults_escalate_the_recovery():
    host = FakeHost(["A", "B"], crash_at=580)
    with host:
        session = open_session(host)
        try:
            for _ in range(2):
                with pytest.raises(WorkerFault):
                    session.run_sync(tcp_case(580), session.ports["A"], [session.ports["B"]])
                done = session.recover_all()
            assert done[0].startswith("A: flr")    # second consecutive fault on A
            assert done[1].startswith("B: flr")
            out = session.run_sync(tcp_case(581), session.ports["A"], [session.ports["B"]])
            assert out.tx.tx_sent == 1
            session.note_healthy("A")
            assert session._faults["A"] == 0
        finally:
            session.close()


# ---- coverage --------------------------------------------------------------

def test_coverage_is_synced_to_the_workers():
    host = FakeHost(["A", "B"], cov=lambda case: [1, 2, 3])
    with host:
        session = open_session(host)
        try:
            feedback = Feedback()
            first = feedback.observe(session.run_sync(tcp_case(900), session.ports["A"],
                                                      [session.ports["B"]]))
            assert first.new_cov == {"A": [1, 2, 3], "B": [1, 2, 3]}
            session.sync_coverage(feedback)
            second = feedback.observe(session.run_sync(tcp_case(901), session.ports["A"],
                                                       [session.ports["B"]]))
            assert second.new_cov == {}
        finally:
            session.close()


class _GoneClient:
    """A client that still believes it is connected while the agent is gone."""

    connected = True
    epoch = 1

    def collect_batch(self, n, timeout):
        raise OSError("connection reset by peer")

    def hello(self, tag_key, want_cov=True):
        raise OSError("connection reset by peer")

    def configure(self, cfg):
        raise OSError("connection reset by peer")

    def cov_sync(self, bitmap):
        raise OSError("connection reset by peer")

    def drain_events(self):
        return []


def test_recover_reports_a_failed_reconnect_while_the_client_still_thinks_it_is_connected():
    from types import SimpleNamespace
    session = Session(None, "g")
    session.ports = {"A": SimpleNamespace(name="A", client=_GoneClient(), caps=None, spec=None)}
    action = session.recover("A", wait=False)
    assert "reconnect failed" in action and "OSError" in action
