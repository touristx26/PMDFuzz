"""The replay and minimize commands against the fake agent."""

from __future__ import annotations

import json

import pytest

from pmdfuzz import proto as P
from pmdfuzz.agent import FakeHost
from pmdfuzz.model import Seg, make_op, serialize
from pmdfuzz.triage import cli
from test_sched_stubs import tcp_case


def _inventory(tmp_path, host, ports=("A", "B"), mode="pair") -> str:
    addr, port = host.start()
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps({
        "hosts": {"h": {"addr": addr, "port": port}},
        "ports": {name: {"host": "h", "bdf": name} for name in ports},
        "groups": {"g": {"ports": list(ports), "mode": mode}},
    }), encoding="utf-8")
    return str(path)


def _fat_case():
    """A case with more than the problem needs: two packets, split segments, an op."""
    first = tcp_case(7, payload=b"A" * 40)
    pkt = first.pkts[0]
    head, body = pkt.data[:54], pkt.data[54:]
    split = pkt.with_(segs=(Seg(head), Seg(body)))
    second = tcp_case(8, payload=b"B" * 80).pkts[0]
    return first.with_(pkts=(split, second), ops=(make_op("MTU_SET", 1500),))


def test_help_is_available_for_both_commands(capsys):
    for command in ("replay", "minimize"):
        with pytest.raises(SystemExit) as exc:
            cli.main(command, ["--help"])
        assert exc.value.code == 0
        assert f"pmdfuzz {command}" in capsys.readouterr().out


def test_replay_reports_a_finding_every_time(tmp_path, capsys):
    host = FakeHost(["A", "B"], anomaly=int(P.AnomalyCode.MBUF_LEAK))
    with host:
        case = tmp_path / "case.json"
        serialize.save(str(case), tcp_case(1))
        rc = cli.main("replay", [str(case), "--inventory", _inventory(tmp_path, host),
                                 "--group", "g", "--n", "2"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "mbuf_leak" in out
    assert "reproduced in 2/2 run(s)" in out


def test_replay_of_a_clean_case_is_not_a_reproducer(tmp_path, capsys):
    host = FakeHost(["A", "B"])
    with host:
        case = tmp_path / "case.json"
        serialize.save(str(case), tcp_case(1))
        rc = cli.main("replay", [str(case), "--inventory", _inventory(tmp_path, host),
                                 "--group", "g", "--n", "2"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "nothing to report" in out
    assert "reproduced in 0/2 run(s)" in out


def test_replay_only_counts_the_requested_kind(tmp_path, capsys):
    host = FakeHost(["A", "B"], anomaly=int(P.AnomalyCode.MBUF_LEAK))
    with host:
        case = tmp_path / "case.json"
        serialize.save(str(case), tcp_case(1))
        rc = cli.main("replay", [str(case), "--inventory", _inventory(tmp_path, host),
                                 "--group", "g", "--n", "1", "--kind", "canary"])
    assert rc == 1
    assert "reproduced in 0/1 run(s)" in capsys.readouterr().out


def test_minimize_writes_a_smaller_case(tmp_path, capsys):
    host = FakeHost(["A", "B"], anomaly=int(P.AnomalyCode.MBUF_LEAK))
    fat = _fat_case()
    with host:
        case = tmp_path / "case.json"
        out = tmp_path / "small.json"
        serialize.save(str(case), fat)
        rc = cli.main("minimize", [str(case), "--inventory", _inventory(tmp_path, host),
                                   "--group", "g", "-o", str(out)])
        small = serialize.load(str(out))
        replay = cli.main("replay", [str(out), "--inventory", _inventory(tmp_path, host),
                                     "--group", "g", "--n", "1"])
    text = capsys.readouterr().out
    assert rc == 0 and replay == 0
    assert "before:" in text and "after:" in text and f"written to {out}" in text
    # the fake reports the leak for every case, whatever it contains, so the
    # minimizer is free to drop everything; a real problem pins its own inputs
    assert small.ops == () and len(small.pkts) <= 1
    assert sum(p.pkt_len for p in small.pkts) <= sum(p.pkt_len for p in fat.pkts)
    assert small.case_id == fat.case_id and small.name == fat.name


def test_minimize_leaves_a_case_that_does_not_reproduce(tmp_path, capsys):
    host = FakeHost(["A", "B"])
    with host:
        case = tmp_path / "case.json"
        out = tmp_path / "small.json"
        serialize.save(str(case), tcp_case(1))
        rc = cli.main("minimize", [str(case), "--inventory", _inventory(tmp_path, host),
                                   "--group", "g", "-o", str(out)])
    assert rc == 1
    assert "does not reproduce" in capsys.readouterr().out
    assert not out.exists()


def test_missing_inventory_and_unknown_group_are_reported(tmp_path, monkeypatch):
    monkeypatch.delenv("PMDFUZZ_INVENTORY", raising=False)
    case = tmp_path / "case.json"
    serialize.save(str(case), tcp_case(1))
    with pytest.raises(SystemExit) as exc:
        cli.main("replay", [str(case), "--group", "g"])
    assert "no inventory" in str(exc.value)

    host = FakeHost(["A", "B"])
    with host:
        with pytest.raises(SystemExit) as exc:
            cli.main("replay", [str(case), "--inventory", _inventory(tmp_path, host),
                                "--group", "nope"])
    assert "no group 'nope'" in str(exc.value)


def test_unknown_command():
    assert cli.main("nope", []) == 2
