"""The store commands: corpus, crashes, findings, cov."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from types import SimpleNamespace

import pytest

from pmdfuzz.model import Case, MbufMeta, Pkt, PortCfg, Seg
from pmdfuzz.store import Corpus, CrashStore, RunDir, Store
from pmdfuzz.store import cli as store_cli

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
COMMANDS = ["corpus", "crashes", "findings", "cov"]


def _case(case_id: int) -> Case:
    return Case(case_id=case_id, cfg=PortCfg(mtu=1500 + case_id),
                pkts=(Pkt(segs=(Seg(b"\x00" * (10 + case_id)),),
                          meta=MbufMeta(ol_flags=(1 << 55) | (1 << 11))),),
                name=f"case-{case_id}")


def _finding(kind: str, severity: str, title: str, case_id: int, worker: str):
    return SimpleNamespace(kind=kind, severity=severity, title=title, detail="",
                           signature=f"sig-{kind}", case_id=case_id, worker=worker,
                           evidence={})


def _run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run([sys.executable, "-m", "pmdfuzz.cli", *args],
                          capture_output=True, text=True, env=env, cwd=ROOT)


@pytest.mark.parametrize("command", COMMANDS)
def test_help(command):
    proc = _run_cli(command, "--help")
    assert proc.returncode == 0, proc.stderr
    assert f"usage: pmdfuzz {command}" in proc.stdout


def test_corpus_command(tmp_path, capsys):
    corpus = Corpus(tmp_path / "c")
    corpus.add(_case(1), "seed")
    corpus.add(_case(2), "new coverage")
    assert store_cli.main("corpus", [str(tmp_path / "c")]) == 0
    out = capsys.readouterr().out
    assert "2 cases in" in out and "new coverage: 1" in out and "seed: 1" in out
    assert store_cli.main("corpus", [str(tmp_path / "c"), "--limit", "1"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 4                       # header, two reasons, one entry
    assert store_cli.main("corpus", [str(tmp_path / "fresh")]) == 0
    assert "0 cases" in capsys.readouterr().out


def test_crashes_command(tmp_path, capsys):
    store = CrashStore(tmp_path / "b")
    bundle = store.add("crash", _case(3), {"host": "A"}, "boom\n", {})
    assert store_cli.main("crashes", [str(tmp_path / "b")]) == 0
    out = capsys.readouterr().out
    assert "1 bundles" in out and bundle in out and "kind=crash" in out and "case=3" in out
    assert store_cli.main("crashes", [str(tmp_path / "b"), "--show", bundle,
                                      "--case", "--log"]) == 0
    out = capsys.readouterr().out
    assert "kind crash, case 3" in out and "host: A" in out
    assert '"id": 3' in out and "boom" in out
    assert store_cli.main("crashes", [str(tmp_path / "b"), "--show", "nope"]) == 2
    assert "cannot load" in capsys.readouterr().err


def test_findings_command(tmp_path, capsys):
    db = tmp_path / "runs.db"
    with Store(db) as store:
        run = store.start_run("camp", {})
        store.add_finding(run, _finding("leak", "error", "leaked", 1, "A0"))
        store.add_finding(run, _finding("crash", "critical", "died", 2, "B0"))
    assert store_cli.main("findings", [str(db)]) == 0
    out = capsys.readouterr().out
    assert "2 findings" in out and "leak - leaked" in out and "crash - died" in out
    assert "camp" in out and "case 2" in out
    assert store_cli.main("findings", [str(db), "--severity", "critical"]) == 0
    out = capsys.readouterr().out
    assert "1 findings" in out and "leak" not in out
    assert store_cli.main("findings", [str(db), "--run", "9"]) == 0
    assert "0 findings" in capsys.readouterr().out
    assert store_cli.main("findings", [str(tmp_path / "missing.db")]) == 2
    assert "no such database" in capsys.readouterr().err
    assert not os.path.exists(tmp_path / "missing.db")


def test_cov_command(tmp_path, capsys):
    bitmap = bytearray(65536)
    bitmap[0:512] = b"\xff" * 512          # one full bucket of 4096 edges
    bitmap[1000] = 0x01
    raw = tmp_path / "cov.bin"
    raw.write_bytes(bytes(bitmap))
    assert store_cli.main("cov", [str(raw)]) == 0
    out = capsys.readouterr().out
    assert "4097 of 524288 edges set" in out
    assert re.search(r"\b0-4095\s+4096 #{" + str(40) + "}", out)

    run = RunDir(tmp_path, "r")
    run.write_cov(bytes(bitmap))
    assert store_cli.main("cov", [run.path]) == 0
    assert "cov.bin" in capsys.readouterr().out
    assert store_cli.main("cov", [str(RunDir(tmp_path, "empty").path)]) == 2
    assert "no cov.bin" in capsys.readouterr().err

    db = tmp_path / "runs.db"
    with Store(db) as store:
        run_id = store.start_run("camp", {})
        store.add_coverage(run_id, [1, 2, 5000])
    assert store_cli.main("cov", [str(db)]) == 0
    out = capsys.readouterr().out
    assert "run 1: 3 distinct edges" in out
    assert store_cli.main("cov", [str(db), "--no-histogram", "--run", "1"]) == 0
    assert "#" not in capsys.readouterr().out
    assert store_cli.main("cov", [str(tmp_path / "nope.bin")]) == 2
    assert "cov:" in capsys.readouterr().err
