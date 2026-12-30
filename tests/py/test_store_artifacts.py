"""Run directories: cases, findings, logs, coverage, metadata."""

from __future__ import annotations

import json
import os
from types import SimpleNamespace

from pmdfuzz.model import Case, MbufMeta, Pkt, PortCfg, Seg
from pmdfuzz.store import RunDir


def _case(case_id: int) -> Case:
    return Case(case_id=case_id, cfg=PortCfg(mtu=1500 + case_id),
                pkts=(Pkt(segs=(Seg(b"\x00" * (10 + case_id)),),
                          meta=MbufMeta(ol_flags=(1 << 55) | (1 << 11))),),
                name=f"case-{case_id}")


def test_layout_and_run_ids(tmp_path):
    run = RunDir(tmp_path)
    assert run.path == os.path.join(str(tmp_path), run.run_id)
    assert sorted(os.listdir(run.path)) == ["cases", "findings", "logs"]
    assert run.run_id[:8].isdigit() and len(run.run_id) >= 15
    other = RunDir(tmp_path)
    assert other.run_id != run.run_id
    named = RunDir(tmp_path, "fixed")
    assert named.run_id == "fixed" and os.path.isdir(named.path)
    assert RunDir.list_runs(tmp_path) == sorted([run.run_id, other.run_id, "fixed"])
    assert RunDir.list_runs(tmp_path / "missing") == []


def test_cases(tmp_path):
    run = RunDir(tmp_path, "r")
    path = run.write_case(_case(1), "new coverage")
    assert os.path.basename(path) == "1.json"
    assert run.read_case(1) == _case(1)
    with open(os.path.splitext(path)[0] + ".reason", encoding="utf-8") as fh:
        assert fh.read() == "new coverage"
    run.write_case(_case(2))
    assert not os.path.exists(os.path.join(run.path, "cases", "2.reason"))
    assert sorted(os.listdir(os.path.join(run.path, "cases"))) == ["1.json", "1.reason", "2.json"]


def test_findings(tmp_path):
    run = RunDir(tmp_path, "r")
    first = run.write_finding(SimpleNamespace(
        kind="leak", severity="error", title="t", detail="d", signature="sig/leak:1",
        case_id=1, worker="A0", evidence={"n": 1}))
    second = run.write_finding({"kind": "crash", "signature": "sig crash"})
    assert os.path.basename(first) == "00001-sig_leak_1.json"
    assert os.path.basename(second) == "00002-sig_crash.json"
    findings = run.findings()
    assert [f["kind"] for f in findings] == ["leak", "crash"]
    assert findings[0]["seq"] == 1 and findings[0]["evidence"] == {"n": 1}
    assert findings[0]["created"] > 0
    assert findings[1]["case_id"] == 0 and findings[1]["file"] == "00002-sig_crash.json"
    with open(os.path.join(run.path, "findings", "notes.txt"), "w", encoding="utf-8") as fh:
        fh.write("x")
    with open(os.path.join(run.path, "findings", "broken.json"), "w", encoding="utf-8") as fh:
        fh.write("{")
    assert len(run.findings()) == 2


def test_logs_coverage_and_metadata(tmp_path):
    run = RunDir(tmp_path, "r")
    log = run.write_log("worker A0.log", "line 1\n")
    run.write_log("worker A0.log", "line 2\n")
    with open(log, encoding="utf-8") as fh:
        assert fh.read() == "line 1\nline 2\n"
    assert os.path.basename(run.write_log("../escape", "x")) == "escape"
    assert os.path.dirname(os.path.join(run.path, "logs", "escape")) == os.path.join(run.path, "logs")

    bitmap = bytes([0xFF, 0x00, 0x0F])
    path = run.write_cov(bitmap)
    assert path.endswith("cov.bin") and run.read_cov() == bitmap
    assert RunDir(tmp_path, "empty").read_cov() == b""

    run.write_run_meta({"name": "campaign", "cases": 3})
    meta = run.read_run_meta()
    assert meta["name"] == "campaign" and meta["run_id"] == "r" and meta["path"] == run.path
    with open(os.path.join(run.path, "run.json"), encoding="utf-8") as fh:
        assert json.load(fh)["cases"] == 3
