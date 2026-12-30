"""The run database: runs, cases, results, findings, coverage, statistics."""

from __future__ import annotations

import threading
from types import SimpleNamespace

from pmdfuzz import proto as P
from pmdfuzz.agent.client import Anomaly, CaseResult
from pmdfuzz.model import Case, Pkt, PortCfg, Seg
from pmdfuzz.store import Store


def _case(case_id: int) -> Case:
    return Case(case_id=case_id, cfg=PortCfg(mtu=1500 + case_id),
                pkts=(Pkt(segs=(Seg(b"\x00" * (10 + case_id)),), tag_off=None),),
                name=f"case-{case_id}")


def _result(case_id: int, worker: str = "A0", anomalies: int = 0, cov=()) -> CaseResult:
    return CaseResult(
        case_id=case_id, status=int(P.Status.ANOMALY) if anomalies else 0, flags=0,
        elapsed_us=100 + case_id, tx_sent=2, tx_not_sent=0, tx_freed=2, rx_count=1,
        anomalies=[Anomaly(int(P.AnomalyCode.MBUF_LEAK), int(P.Severity.ERROR), f"leak {i}")
                   for i in range(anomalies)],
        xstats=[("tx_packets", 2)], cov=list(cov), rx=[], worker=worker)


def _finding(case_id: int, kind: str = "leak", severity: str = "error"):
    return SimpleNamespace(kind=kind, severity=severity, title=f"{kind} in case {case_id}",
                           detail="mbufs were not returned", signature=f"sig-{kind}",
                           case_id=case_id, worker="A0", evidence={"leaked": 3})


def test_run_cases_results_findings(tmp_path):
    with Store(tmp_path / "runs.db") as store:
        run = store.start_run("campaign", {"group": "g0", "seed": 1})
        assert run == 1
        for case_id, origin in ((1, "seed"), (2, "mutation"), (3, "mutation")):
            store.add_case(run, _case(case_id), origin)
        assert store.case(run, 2) == _case(2)
        assert store.case(run, 99) is None
        assert [c.case_id for c in store.cases(run)] == [1, 2, 3]
        assert [r["origin"] for r in store.case_rows(run)] == ["seed", "mutation", "mutation"]
        assert store.case_rows(run)[0]["name"] == "case-1"

        store.add_result(run, _result(1))
        store.add_result(run, _result(2, anomalies=2))
        store.add_result(run, _result(2, worker="B0", cov=[7, 9]))
        rows = store.results(run)
        assert [r["worker"] for r in rows] == ["A0", "A0", "B0"]
        assert rows[1]["anomaly_count"] == 2
        assert rows[1]["anomalies"][0]["text"] == "leak 0"
        assert rows[2]["cov_count"] == 2 and rows[0]["status"] == 0
        assert len(store.results(run, limit=1)) == 1

        first = store.add_finding(run, _finding(2))
        second = store.add_finding(run, {"kind": "crash", "severity": "critical",
                                          "title": "worker died", "detail": "SIGSEGV",
                                          "signature": "sig-crash", "case_id": 2,
                                          "worker": "A0", "evidence": {"signal": 11}})
        assert (first, second) == (1, 2)
        findings = store.findings(run)
        assert [f["kind"] for f in findings] == ["leak", "crash"]
        assert findings[0]["evidence"] == {"leaked": 3}
        assert findings[1]["severity"] == "critical"
        assert store.findings(999) == []

        stats = store.stats(run)
        assert stats["cases"] == 3 and stats["results"] == 3
        assert stats["anomalies"] == 2 and stats["coverage_ids_reported"] == 2
        assert stats["findings"] == 2
        assert stats["findings_by_kind"] == {"leak": 1, "crash": 1}
        assert stats["findings_by_severity"] == {"error": 1, "critical": 1}
        assert stats["tx_sent"] == 6 and stats["rx_count"] == 3
        assert stats["coverage_edges"] == 0

        store.finish_run(run, {"cases": 3})
        runs = store.runs()
        assert len(runs) == 1 and runs[0]["name"] == "campaign"
        assert runs[0]["config"] == {"group": "g0", "seed": 1}
        assert runs[0]["stats"] == {"cases": 3} and runs[0]["finished"] > runs[0]["started"]


def test_data_survives_reopening(tmp_path):
    path = tmp_path / "runs.db"
    with Store(path) as store:
        run = store.start_run("first", {})
        store.add_case(run, _case(5), "seed")
        store.add_result(run, _result(5, anomalies=1))
        store.add_finding(run, _finding(5))
    with Store(path) as store:
        assert [r["name"] for r in store.runs()] == ["first"]
        assert store.case(1, 5) == _case(5)
        assert len(store.results(1)) == 1 and len(store.findings(1)) == 1
        run = store.start_run("second", {})
        assert run == 2


def test_case_is_replaced_by_id(tmp_path):
    with Store(tmp_path / "runs.db") as store:
        run = store.start_run("r", {})
        store.add_case(run, _case(1), "seed")
        store.add_case(run, _case(1).with_(name="changed"), "mutation")
        assert len(store.cases(run)) == 1
        assert store.case(run, 1).name == "changed"
        assert store.case_rows(run)[0]["origin"] == "mutation"


def test_findings_accept_odd_evidence(tmp_path):
    with Store(tmp_path / "runs.db") as store:
        run = store.start_run("r", {})
        store.add_finding(run, SimpleNamespace(kind="x", evidence={"ids": {1, 2}, "obj": object()}))
        store.add_finding(run, SimpleNamespace())            # everything defaulted
        findings = store.findings(run)
        assert findings[0]["evidence"]["ids"] == "{1, 2}"    # a set, stringified
        assert isinstance(findings[0]["evidence"]["obj"], str)
        assert findings[1]["kind"] == "" and findings[1]["case_id"] == 0
        assert findings[1]["evidence"] == {}


def test_coverage(tmp_path):
    with Store(tmp_path / "runs.db") as store:
        run = store.start_run("r", {})
        assert store.add_coverage(run, [1, 2, 3]) == 3
        assert store.add_coverage(run, [3, 4]) == 1
        assert store.add_coverage(run, []) == 0
        assert store.coverage(run) == {1: 1, 2: 1, 3: 2, 4: 1}
        assert store.coverage(999) == {}
        assert store.stats(run)["coverage_edges"] == 4


def test_empty_run_statistics(tmp_path):
    with Store(tmp_path / "runs.db") as store:
        stats = store.stats(42)
        assert stats["cases"] == 0 and stats["results"] == 0 and stats["findings"] == 0
        assert stats["findings_by_kind"] == {} and stats["avg_elapsed_us"] == 0


def test_writes_from_several_threads(tmp_path):
    with Store(tmp_path / "runs.db") as store:
        run = store.start_run("r", {})

        def writer(worker: str) -> None:
            for i in range(25):
                store.add_result(run, _result(i, worker=worker))
                store.add_case(run, _case(1000 + i), "mutation")

        threads = [threading.Thread(target=writer, args=(f"W{i}",)) for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len(store.results(run)) == 100
        assert len(store.cases(run)) == 25


def test_in_memory_database():
    with Store(":memory:") as store:
        run = store.start_run("r", {})
        store.add_case(run, _case(1), "seed")
        assert store.case(run, 1) == _case(1)
