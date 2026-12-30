"""The campaign loop against the fake agent."""

from __future__ import annotations

import pytest

from pmdfuzz import proto as P
from pmdfuzz.agent import FakeHost
from pmdfuzz.model import serialize
from pmdfuzz.sched import Campaign, CampaignConfig, Session
from test_sched_stubs import (StubCorpus, StubCrashes, StubEngine, StubStore, StubTriage,
                              inventory_for, tcp_case)


def run_campaign(host, cfg: CampaignConfig, **kw):
    """Run a campaign to the end; returns (summary, campaign, log lines)."""
    session = Session(inventory_for(host), "g", timeout=5.0)
    logs: list = []
    campaign = Campaign(cfg, session, log=logs.append, **kw)
    summary = campaign.run()
    return summary, campaign, logs


def config(**kw) -> CampaignConfig:
    base = dict(group="g", duration_s=0, max_cases=5, progress_every=1)
    base.update(kw)
    return CampaignConfig(**base)


def plain_seeds() -> StubCorpus:
    """Seeds the fake agent reproduces exactly (it does not complete checksums)."""
    return StubCorpus([tcp_case(1), tcp_case(2)])


def test_runs_until_the_case_limit():
    host = FakeHost(["A", "B"])
    with host:
        summary, campaign, logs = run_campaign(host, config())
    assert summary.cases == 5 and summary.stop_reason == "max cases"
    assert summary.crashes == 0 and summary.hangs == 0 and summary.lost == 0
    assert summary.duration_s >= 0 and summary.corpus >= 1
    assert "max cases" in summary.describe()
    assert any("cases 5" in line for line in logs)


def test_default_seeds_run_without_an_engine():
    host = FakeHost(["A", "B"])
    with host:
        summary, campaign, _ = run_campaign(host, config(max_cases=4), corpus=plain_seeds())
    assert summary.cases == 4 and summary.findings == 0


def test_configured_seeds_are_mutated(tmp_path):
    path = tmp_path / "seed.json"
    serialize.save(str(path), tcp_case(4242))
    host = FakeHost(["A", "B"], cov=lambda case: [])
    engine = StubEngine(change=lambda case: case.with_(name="mutated"))
    with host:
        summary, campaign, _ = run_campaign(
            host, config(max_cases=3, seeds=[str(path)]), engine=engine)
    # the first mutation is of the seed, which runs under a fresh id and keeps its own
    assert len(engine.calls) == 3
    assert engine.cases[0].provenance["seed_id"] == 4242
    assert engine.cases[0].case_id != 4242
    assert summary.cases == 3


def test_batch_mode_runs_several_cases_at_once():
    host = FakeHost(["A", "B"])
    store = StubStore()
    with host:
        summary, campaign, _ = run_campaign(
            host, config(mode="batch", batch_size=4, max_cases=8), store=store,
            corpus=plain_seeds())
    assert summary.cases == 8 and summary.findings == 0
    assert len({case_id for _run, case_id, _origin in store.cases}) == 8
    assert len(store.results) >= 8


def test_stop_conditions():
    # a clock that runs out quickly (zero limits would mean "no limit")
    ticks = [0.0]

    def clock():
        ticks[0] += 0.4
        return ticks[0]

    host = FakeHost(["A", "B"])
    with host:
        summary, _, _ = run_campaign(host, config(max_cases=0, duration_s=1.0), clock=clock,
                                     corpus=plain_seeds())
    assert summary.stop_reason == "duration" and 0 < summary.cases < 20


def test_external_stop():
    host = FakeHost(["A", "B"])
    campaign_box = {}

    class Stopping(StubEngine):
        def mutate(self, case, caps=None, k=None):
            if self.calls:
                campaign_box["campaign"].stop()      # while the second case is being built
            return super().mutate(case, caps, k)

    with host:
        session = Session(inventory_for(host), "g", timeout=5.0)
        campaign = Campaign(config(), session, engine=Stopping(), corpus=plain_seeds(),
                            log=lambda *a: None)
        campaign_box["campaign"] = campaign
        summary = campaign.run()
    # the case in flight is finished, then the loop stops
    assert summary.stop_reason == "stopped" and summary.cases == 2


def test_bad_configuration_is_refused():
    host = FakeHost(["A"])
    with host:
        session = Session(inventory_for(host, ports=("A",), mode="loop"), "g")
        with pytest.raises(ValueError, match="bad campaign configuration"):
            Campaign(config(mode="fast"), session).run()


# ---- findings --------------------------------------------------------------

def test_findings_are_recorded_confirmed_and_bundled():
    host = FakeHost(["A", "B"], anomaly=int(P.AnomalyCode.MBUF_LEAK))
    store, triage, crashes = StubStore(), StubTriage(), StubCrashes()
    with host:
        summary, campaign, logs = run_campaign(
            host, config(max_cases=3), store=store, triage=triage, crashes=crashes,
            corpus=plain_seeds())
    assert summary.cases == 3
    assert summary.findings == 2                  # the sender and the receiver report it
    assert {f.worker for _run, f in store.findings} == {"A", "B"}
    assert all(f.kind == "mbuf_leak" for _run, f in store.findings)
    assert len(triage.confirmed) == 1 and triage.minimized
    assert len(crashes.added) == 1
    kind, case, env, log, meta = crashes.added[0]
    assert kind == "mbuf_leak" and meta["kind"] == "mbuf_leak"
    assert env["tag_key"].startswith("0x") and "python" in env
    assert any("mbuf_leak" in line for line in logs)


def test_repeated_findings_are_counted_once():
    host = FakeHost(["A", "B"], anomaly=int(P.AnomalyCode.MBUF_LEAK))
    with host:
        summary, _, _ = run_campaign(host, config(max_cases=6), triage=StubTriage(),
                                     corpus=plain_seeds())
    assert summary.findings == 2 and summary.repeats == 10


def test_unconfirmed_finding_is_not_bundled():
    host = FakeHost(["A", "B"], anomaly=int(P.AnomalyCode.MBUF_LEAK))
    triage, crashes = StubTriage(confirm=False), StubCrashes()
    with host:
        summary, _, logs = run_campaign(
            host, config(max_cases=2), triage=triage, crashes=crashes,
            corpus=plain_seeds())
    assert summary.findings == 2 and crashes.added == []
    assert any("did not reproduce" in line for line in logs)


def test_minimized_case_goes_into_the_bundle():
    small = tcp_case(99, payload=b"x")
    host = FakeHost(["A", "B"], anomaly=int(P.AnomalyCode.MBUF_LEAK))
    crashes = StubCrashes()
    with host:
        run_campaign(host, config(max_cases=1), triage=StubTriage(minimized=small),
                     crashes=crashes, corpus=plain_seeds())
    assert crashes.added and crashes.added[0][1] is small


def test_stop_on_finding():
    host = FakeHost(["A", "B"], anomaly=int(P.AnomalyCode.MBUF_LEAK))
    with host:
        summary, _, _ = run_campaign(
            host, config(max_cases=10, stop_on_finding=True), triage=StubTriage(),
            corpus=plain_seeds())
    assert summary.stop_reason == "stopped" and summary.cases == 1


def test_finding_limit():
    host = FakeHost(["A", "B"], anomaly=int(P.AnomalyCode.MBUF_LEAK))
    with host:
        summary, _, _ = run_campaign(
            host, config(max_cases=50, max_findings=1), triage=StubTriage(),
            corpus=plain_seeds())
    assert summary.stop_reason == "max findings" and summary.findings >= 1
    assert summary.cases == 1


# ---- faults ----------------------------------------------------------------

def test_crash_is_recorded_and_the_run_goes_on():
    host = FakeHost(["A", "B"], crash_after=1)
    store, triage, crashes = StubStore(), StubTriage(), StubCrashes()
    with host:
        summary, campaign, logs = run_campaign(
            host, config(max_cases=4), store=store, triage=triage, crashes=crashes,
            corpus=plain_seeds())
    assert summary.crashes == 1 and summary.findings == 1 and summary.lost == 0
    assert [f.kind for _run, f in store.findings] == ["crash"]
    assert store.findings[0][1].severity == "crit"
    assert summary.cases == 4                       # the run continued after the crash
    assert triage.confirmed and crashes.added and crashes.added[0][0] == "crash"
    assert any(line.startswith("[crash]") for line in logs)


def test_hang_is_recorded():
    host = FakeHost(["A", "B"], hang_after=1, hang_restart_delay=0.05)
    with host:
        summary, _, logs = run_campaign(host, config(max_cases=3), triage=StubTriage(),
                                        corpus=plain_seeds())
    assert summary.hangs == 1 and summary.findings == 1 and summary.cases == 3
    assert any(line.startswith("[hang]") for line in logs)


def test_ended_worker_session_is_reopened():
    host = FakeHost(["A", "B"], crash_after=1, crash_restart_delay=None)
    with host:
        summary, _, logs = run_campaign(host, config(max_cases=3), triage=StubTriage(),
                                        corpus=plain_seeds())
    assert summary.crashes == 1 and summary.lost == 0 and summary.cases == 3
    assert any("reconnect" in line for line in logs)


def test_agent_that_is_gone_is_reported_not_raised():
    host = FakeHost(["A", "B"])
    engine = StubEngine(change=lambda case: (host.stop(), case)[1])   # dies on the first case
    session = Session(inventory_for(host), "g", timeout=0.5)
    logs: list = []
    campaign = Campaign(config(max_cases=2, max_consecutive_faults=2), session,
                        engine=engine, corpus=plain_seeds(), log=logs.append)
    summary = campaign.run()
    # no case completes, so the fault limit is what ends the run
    assert summary.lost == 2 and summary.cases == 0
    assert summary.stop_reason == "too many faults"
    assert any("reopen failed" in line for line in logs)


def test_session_that_cannot_be_opened_ends_the_run():
    from pmdfuzz.agent import Inventory
    host = FakeHost(["A", "B"])
    addr, port = host.start()
    host.stop()
    inventory = Inventory.from_dict({
        "hosts": {"h": {"addr": addr, "port": port}},
        "ports": {"A": {"host": "h", "bdf": "A"}, "B": {"host": "h", "bdf": "B"}},
        "groups": {"g": {"ports": ["A", "B"], "mode": "pair"}},
    })
    session = Session(inventory, "g", timeout=0.5)
    logs: list = []
    summary = Campaign(config(), session, log=logs.append).run()
    assert summary.cases == 0 and summary.stop_reason == "session unavailable"
    assert any("cannot open the session" in line for line in logs)


# ---- corpus and store ------------------------------------------------------

def test_interesting_cases_go_to_the_corpus():
    counter = {"n": 0}

    def cov(case):
        counter["n"] += 1
        return [counter["n"]]                      # every case brings something new

    host = FakeHost(["A", "B"], cov=cov)
    corpus = StubCorpus()
    with host:
        summary, campaign, logs = run_campaign(host, config(max_cases=4), corpus=corpus)
    assert len(corpus.added) == 4
    assert all(reason.startswith("cov+") for _id, reason in corpus.added)
    assert summary.edges == 8                     # four ids on each of the two ports
    seeds = int(next(line for line in logs if "seed(s)" in line).split(": ")[1].split()[0])
    assert seeds > 4                               # the generator's corpus, not the fallback
    assert summary.corpus == seeds + 4             # every seed and the four new cases


def test_store_sees_the_whole_run():
    host = FakeHost(["A", "B"])
    store = StubStore()
    with host:
        summary, _, _ = run_campaign(host, config(max_cases=2), store=store,
                                     corpus=plain_seeds())
    assert store.runs and store.runs[0][0] == "campaign"
    assert len(store.cases) == 2 and len(store.results) >= 2
    assert store.finished and store.finished[0][0] == 7
    assert store.finished[0][1]["cases"] == 2


def test_coverage_ids_reach_the_store():
    counter = {"n": 0}

    def cov(case):
        counter["n"] += 1
        return [counter["n"]]                      # every case brings a new edge

    host = FakeHost(["A", "B"], cov=cov)
    store = StubStore()
    with host:
        summary, _, _ = run_campaign(host, config(max_cases=3), store=store,
                                     corpus=plain_seeds())
    # the fake hands out a new id for every case of every port
    assert sorted(store.coverage[7]) == [1, 2, 3, 4, 5, 6]
    assert summary.edges == 6                     # three ids on each of the two ports


def test_corpus_supplies_the_seeds():
    host = FakeHost(["A", "B"], cov=lambda case: [])
    corpus = StubCorpus([tcp_case(11), tcp_case(12)])
    engine = StubEngine()
    with host:
        summary, _, _ = run_campaign(host, config(max_cases=2), corpus=corpus, engine=engine)
    seed_ids = [c.provenance["seed_id"] for c in engine.cases]
    assert len(seed_ids) == 2 and set(seed_ids) <= {11, 12}


def test_interesting_case_replaces_the_seed_as_the_pick():
    counter = {"n": 0}

    def cov(case):
        counter["n"] += 1
        return [counter["n"]]

    host = FakeHost(["A", "B"], cov=cov)
    engine = StubEngine()
    with host:
        summary, _, _ = run_campaign(host, config(max_cases=3), engine=engine)
    # the first case is a seed; it brings news and is picked again afterwards
    assert "seed_id" in engine.cases[0].provenance
    assert engine.cases[0].case_id != engine.cases[0].provenance["seed_id"]
    assert engine.cases[1].case_id != engine.cases[0].case_id
    assert summary.corpus >= 2
