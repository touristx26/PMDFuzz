"""The agent commands: help, hosts and ports against a fake host, deploy dry
run, and the end-to-end selftest."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from pmdfuzz import cli
from pmdfuzz.agent import cli as agent_cli
from pmdfuzz.agent.fake import FakeHost

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
COMMANDS = ["hosts", "ports", "deploy", "selftest"]


def _run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run([sys.executable, "-m", "pmdfuzz.cli", *args],
                          capture_output=True, text=True, env=env, cwd=ROOT)


def _inventory(tmp_path, host) -> str:
    inv = {
        "hosts": {"A": {"addr": host.addr, "port": host.port,
                        "builds": {"rel": "/w/rel"}}},
        "ports": {"A0": {"host": "A", "bdf": "0000:3b:00.0"},
                  "A1": {"host": "A", "bdf": "0000:3b:00.1"}},
        "groups": {"g0": {"ports": ["A0", "A1"], "mode": "pair"}},
    }
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(inv), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("command", COMMANDS)
def test_help(command):
    proc = _run_cli(command, "--help")
    assert proc.returncode == 0, proc.stderr
    assert f"usage: pmdfuzz {command}" in proc.stdout


def test_top_level_help_and_unknown_command():
    proc = _run_cli()
    assert proc.returncode == 0 and "commands:" in proc.stdout
    assert "pmdfuzz <command>" in proc.stdout
    proc = _run_cli("nope")
    assert proc.returncode == 2 and "unknown command" in proc.stderr
    assert cli.main(["nope"]) == 2


def test_hosts_and_ports_against_the_fake_agent(tmp_path, capsys):
    host = FakeHost(["0000:3b:00.0", "0000:3b:00.1"])
    host.start()
    try:
        path = _inventory(tmp_path, host)
        assert agent_cli.main("hosts", ["-i", path]) == 0
        out = capsys.readouterr().out
        assert "A " in out and "builds: rel" in out and "fake-host" not in out

        assert agent_cli.main("hosts", ["-i", path, "--check"]) == 0
        out = capsys.readouterr().out
        assert "fake-host" in out and "supervisor builds: rel" in out

        assert agent_cli.main("ports", ["-i", path]) == 0
        out = capsys.readouterr().out
        assert "A0: 0000:3b:00.0" in out and "19e5:0222" in out

        assert agent_cli.main("ports", ["-i", path, "--caps"]) == 0
        out = capsys.readouterr().out
        assert "net_hinic3" in out and "TCP_TSO" in out and "xstats" not in out

        assert agent_cli.main("ports", ["-i", path, "--host", "ghost"]) == 0
        assert capsys.readouterr().out == ""
    finally:
        host.stop()


def test_unreachable_host_is_reported(tmp_path, capsys):
    host = FakeHost(["0000:3b:00.0"])
    addr, port = host.start()
    host.stop()
    path = tmp_path / "inv.json"
    path.write_text(json.dumps({
        "hosts": {"A": {"addr": addr, "port": port}},
        "ports": {"A0": {"host": "A", "bdf": "0000:3b:00.0"}}}), encoding="utf-8")
    assert agent_cli.main("hosts", ["-i", str(path), "--check"]) == 1
    assert "UNREACHABLE" in capsys.readouterr().out
    assert agent_cli.main("ports", ["-i", str(path)]) == 1
    assert "UNREACHABLE" in capsys.readouterr().out


def test_missing_inventory(capsys):
    assert agent_cli.main("hosts", ["-i", "does-not-exist.json"]) == 2
    assert "inventory:" in capsys.readouterr().err
    assert agent_cli.main("ports", ["-i", "does-not-exist.json"]) == 2
    capsys.readouterr()


def test_inventory_with_an_unknown_host(tmp_path, capsys):
    path = tmp_path / "inv.json"
    path.write_text(json.dumps({"hosts": {}, "ports": {"P": {"host": "ghost", "bdf": "x"}}}),
                    encoding="utf-8")
    assert agent_cli.main("ports", ["-i", str(path)]) == 1
    assert "unknown host" in capsys.readouterr().out


def test_deploy_dry_run(tmp_path, capsys):
    path = tmp_path / "inv.json"
    path.write_text(json.dumps({"hosts": {"A": {"addr": "10.0.0.1"}}}), encoding="utf-8")
    rc = agent_cli.main("deploy", ["-i", str(path), "--host", "A", "--dpdk", "/root/dpdk",
                                   "--builds", "rel,asan", "--dry-run", "--no-restart"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "build_agent.sh" in out and "--asan" in out and "deployed rel, asan" in out

    assert agent_cli.main("deploy", ["-i", str(path), "--host", "Z", "--dpdk", "/x"]) == 2
    assert "inventory:" in capsys.readouterr().err


def test_selftest_passes(capsys):
    assert agent_cli.main("selftest", ["--cases", "2"]) == 0
    out = capsys.readouterr().out
    assert "selftest passed" in out and "[FAIL]" not in out
