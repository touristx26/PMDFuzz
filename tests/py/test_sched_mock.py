"""A mock port in a session: no receivers, roles kept, injected receives."""

from __future__ import annotations

import random
from dataclasses import replace

from pmdfuzz import proto as P
from pmdfuzz.agent import Inventory, client as client_mod
from pmdfuzz.agent.client import BatchOutcome, CaseResult
from pmdfuzz.mock import cqe as C
from pmdfuzz.mock import gen as G
from pmdfuzz.model import Case, PortCaps
from pmdfuzz.sched import Session
from pmdfuzz.triage import analyze_outcome
from test_oracle_mock import USABLE, snap_from_view
from test_sched_stubs import tcp_case


class MockClient:
    """A worker that simulates the device: it accepts TX, INJECT and ops cases."""

    instances: list = []

    def __init__(self, addr, port, req, label="", timeout=10.0):
        self.req = req
        self.label = label
        self.epoch = 0
        self.connected = True
        self.events: list = []
        self.sent: list = []
        self.cov = b""
        self.form = C.form_from_eal_extra(req.eal_extra)
        MockClient.instances.append(self)

    def connect(self):
        return P.OpenAckWire(0, len(MockClient.instances), 1, 4242, "")

    def hello(self, tag_key, want_cov=True):
        return PortCaps(pmd_name="net_hinic3", bdf=self.req.port_bdf,
                        mac="00:19:e5:00:00:00",
                        flags=P.WF_MOCK | P.WF_HAS_INJECT | P.WF_HAS_COV,
                        cov_map_size=P.COV_MAP_SIZE, data_room_size=2048, headroom=128)

    def configure(self, cfg):
        return None, []

    def send_batch(self, cases):
        self.sent.append(list(cases))

    def collect_batch(self, n, timeout, grace=1.0):
        return BatchOutcome([self._result(c) for c in self.sent[-1][:n]], True, [])

    def drain_events(self):
        out, self.events = self.events, []
        return out

    def cov_sync(self, bitmap):
        self.cov = bitmap

    def close(self):
        self.connected = False

    def _result(self, case):
        res = CaseResult(case_id=case.case_id, status=0, flags=0, elapsed_us=1,
                         tx_sent=case.n_copies, tx_not_sent=0, tx_freed=case.n_copies,
                         rx_count=0, worker=self.label)
        if case.role == P.Role.INJECT:
            res.rx = self._injected(case)
            res.rx_count = len(res.rx)
        return res

    def _injected(self, case):
        snaps = []
        for hw in case.hw:
            if hw.kind != P.HwKind.CQE:
                continue
            view = C.pmd_view(C.unpack(hw.data, self.form), buf_len=USABLE)
            if view.get("done") is False:
                continue
            snaps.append(snap_from_view(view, self.form))
        return snaps


class LyingMockClient(MockClient):
    """A mock worker whose receive function reports the wrong packet length."""

    def _injected(self, case):
        return [replace(s, meta=replace(s.meta, pkt_len=s.meta.pkt_len + 1,
                                         data_len=s.segs[0].data_len + 1))
                for s in super()._injected(case)]


def mock_inventory(eal_extra: str = "model=sp620 rx_cqe_compact_en=0") -> Inventory:
    return Inventory.from_dict({
        "hosts": {"h": {"addr": "127.0.0.1", "port": 1}},
        "ports": {"M": {"host": "h", "bdf": "M", "eal_extra": eal_extra}},
        "groups": {"g": {"ports": ["M"], "mode": "pair"}},
    })


def open_session(monkeypatch, cls=MockClient, eal_extra="model=sp620 rx_cqe_compact_en=0"):
    monkeypatch.setattr(client_mod, "WorkerClient", cls)
    session = Session(mock_inventory(eal_extra), "g")
    session.open()
    return session


def inject_case(case_id: int = 1, pkt_len: int = 64) -> Case:
    return Case(case_id=case_id, role=P.Role.INJECT, name="inject",
                hw=(G.valid(C.FORM_SEPARATE, pkt_len=pkt_len), G.fill(64)))


def test_mock_port_is_recognised(monkeypatch):
    session = open_session(monkeypatch)
    port = session.ports["M"]
    assert port.mock and port.caps.flags & P.WF_MOCK and port.caps.flags & P.WF_HAS_INJECT


def test_there_is_nothing_to_probe(monkeypatch):
    session = open_session(monkeypatch)
    result = session.group.probe(10)
    assert result.matrix == {} and any("mock" in note for note in result.notes)


def test_a_mock_sender_has_no_receivers(monkeypatch):
    session = open_session(monkeypatch)
    sender, receivers = session.group.choose(random.Random(1))
    assert sender.name == "M" and receivers == []


def test_tx_case_runs_on_the_port_alone(monkeypatch):
    session = open_session(monkeypatch)
    out = session.run_sync(tcp_case(1))
    client = session.ports["M"].client
    assert out.rx == {} and out.tx_port == "M" and out.tx.worker == "M"
    assert any("mock" in note for note in out.notes)
    sent = client.sent[-1]
    assert len(sent) == 1 and sent[0].role == P.Role.TX
    assert sent[0].flags & P.CASE_F_CAPTURE_FULL
    assert analyze_outcome(out, session.caps_of(), forms=session.mock_forms()) == []


def test_inject_case_keeps_its_role_and_descriptors(monkeypatch):
    session = open_session(monkeypatch)
    case = inject_case(7)
    out = session.run_sync(case)
    sent = session.ports["M"].client.sent[-1][0]
    assert sent.role == P.Role.INJECT and sent.hw == case.hw and not sent.pkts
    assert len(out.tx.rx) == 1 and out.tx.rx_count == 1
    assert session.mock_forms() == {"M": C.FORM_SEPARATE}
    assert analyze_outcome(out, session.caps_of(), forms=session.mock_forms()) == []


def test_inject_mismatch_is_reported(monkeypatch):
    session = open_session(monkeypatch, cls=LyingMockClient)
    out = session.run_sync(inject_case(8))
    findings = analyze_outcome(out, session.caps_of(), forms=session.mock_forms())
    assert sorted(f.kind for f in findings) == ["inject_pkt_len", "rx_meta_pkt_len"]


def test_a_receiving_role_is_sent_as_tx(monkeypatch):
    session = open_session(monkeypatch)
    session.run_sync(tcp_case(2).for_role(P.Role.RX))
    assert session.ports["M"].client.sent[-1][0].role == P.Role.TX


def test_ops_only_case_keeps_its_role(monkeypatch):
    session = open_session(monkeypatch)
    from pmdfuzz.model import make_op
    case = Case(case_id=3, role=P.Role.NONE, ops=(make_op("MTU_SET", 1500),))
    session.run_sync(case)
    assert session.ports["M"].client.sent[-1][0].role == P.Role.NONE


def test_batch_keeps_every_role(monkeypatch):
    session = open_session(monkeypatch)
    cases = [tcp_case(10), inject_case(11), tcp_case(12)]
    outs = session.run_batch(cases)
    sent = session.ports["M"].client.sent[-1]
    assert [c.role for c in sent] == [P.Role.TX, P.Role.INJECT, P.Role.TX]
    assert [o.case.case_id for o in outs] == [10, 11, 12]
    assert [len(o.tx.rx) for o in outs] == [0, 1, 0]
    assert all(o.rx == {} for o in outs)


def test_entry_form_follows_the_open_options(monkeypatch):
    session = open_session(monkeypatch, eal_extra="")
    assert session.mock_forms() == {"M": C.FORM_COMPACT}
    session = open_session(monkeypatch, eal_extra="model=sp230 rx_cqe_compact_en=0")
    assert session.mock_forms() == {"M": C.FORM_SEP_COMPACT}


def test_campaign_seeds_and_mutates_the_receive_path(monkeypatch):
    from pmdfuzz.mut import MutationEngine, mock_mutators
    from pmdfuzz.sched import Campaign, CampaignConfig
    MockClient.instances.clear()
    monkeypatch.setattr(client_mod, "WorkerClient", MockClient)
    session = Session(mock_inventory(), "g")
    logs: list = []
    campaign = Campaign(
        CampaignConfig(name="m", group="g", duration_s=0, max_cases=60, progress_every=1000),
        session, engine=MutationEngine(3, mutators=mock_mutators()), log=logs.append)
    summary = campaign.run()
    sent = [c for client in MockClient.instances for batch in client.sent for c in batch]
    inject = [c for c in sent if c.role == P.Role.INJECT]
    assert summary.cases == 60 and summary.stop_reason == "max cases"
    # the seeds carry both paths, and the receive path is really exercised
    assert len(inject) >= 20 and any(c.role == P.Role.TX for c in sent)
    # (cases without descriptors also reach the port: the minimizer probes them)
    assert sum(1 for c in inject if c.hw) >= 20
    # every seed of the layout was offered to the selector
    from pmdfuzz.mock.cases import inject_seeds
    assert len(campaign.feedback.selector) >= len(inject_seeds(C.FORM_SEPARATE, None))
    # the engine was told the layout and changed descriptors
    changed = [c for c in inject if any(m.startswith("hw_")
                                        for m in c.provenance.get("mutators", ()))]
    assert changed
    assert any(c.hw != inject_seeds(C.FORM_SEPARATE, None, seed=1)[0].hw for c in changed)
