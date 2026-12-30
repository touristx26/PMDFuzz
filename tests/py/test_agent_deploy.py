"""Deployment: what commands are built, and how failures are reported.

Nothing here talks to a real host: ``subprocess.run`` and ``shutil.which``
are replaced.
"""

from __future__ import annotations

import subprocess

import pytest

from pmdfuzz.agent import deploy
from pmdfuzz.agent.inventory import HostSpec

HOST = HostSpec(name="A", addr="10.0.0.1", user="root",
                ssh_opts=["-o", "StrictHostKeyChecking=no"],
                supervisor="/opt/pmdfuzz/bin/pmdfuzz-supervisor")


def _tools(monkeypatch, names=("ssh", "rsync", "scp")):
    monkeypatch.setattr(deploy.shutil, "which",
                        lambda tool: f"/usr/bin/{tool}" if tool in names else None)


def _completed(command, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(command, returncode, stdout, stderr)


def _no_run(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("nothing may run in a dry run")
    monkeypatch.setattr(deploy.subprocess, "run", boom)


def test_flavors_and_build_dirs():
    assert [deploy.flavor_of(n) for n in ("rel", "asan", "cov", "mock", "release",
                                           "rel-asan", "cov-mock")] == \
        ["rel", "asan", "cov", "mock", "rel", "asan", "cov"]
    assert deploy.dpdk_build_dir("/root/dpdk", "rel") == "/root/dpdk/build"
    assert deploy.dpdk_build_dir("/root/dpdk", "asan") == "/root/dpdk/build-asan"


def test_dry_run_lists_every_step(monkeypatch):
    _no_run(monkeypatch)
    _tools(monkeypatch)
    result = deploy.deploy_host(HOST, "/root/dpdk", ["rel", "asan", "cov", "mock"],
                                dry_run=True, hinic3_repo="/root/hinic3")
    assert result.ok and result.host == "A" and result.builds == ["rel", "asan", "cov", "mock"]
    names = [s.name for s in result.steps]
    assert names[:3] == ["sync agent", "sync proto", "sync scripts"]
    assert names[-1] == "restart supervisor"
    assert all(s.returncode == 0 and s.output == "(dry run)" for s in result.steps)
    text = "\n".join(" ".join(s.command) for s in result.steps)
    assert "build_dpdk.sh /root/dpdk /root/hinic3 /root/dpdk/build\n" in text
    assert "build_dpdk.sh /root/dpdk /root/hinic3 /root/dpdk/build-asan --asan" in text
    assert "build_dpdk.sh /root/dpdk /root/hinic3 /root/dpdk/build-cov --cov" in text
    assert "build_dpdk.sh /root/dpdk /root/hinic3 /root/dpdk/build-mock --mock" in text
    assert "build_agent.sh /root/dpdk/build/pkgconfig /opt/pmdfuzz/builds/rel\n" in text
    assert "build_agent.sh /root/dpdk/build-asan/pkgconfig /opt/pmdfuzz/builds/asan --asan" in text
    assert "build_agent.sh /root/dpdk/build-cov/pkgconfig /opt/pmdfuzz/builds/cov --cov" in text
    assert "build_mock.sh /root/dpdk /root/hinic3 /root/dpdk/build-mock" in text
    assert "install_supervisor.sh /opt/pmdfuzz" in text
    # sources go through rsync, every remote command through ssh, with the host's options
    for step in result.steps:
        if step.name.startswith("sync"):
            assert step.command[0] == "rsync" and "root@10.0.0.1:/opt/pmdfuzz/src/" in step.command[-1]
        else:
            assert step.command[:2] == ["ssh", "-o"] and step.command[-2] == "root@10.0.0.1"
            pairs = [step.command[i:i + 2] for i in range(len(step.command) - 1)]
            assert ["-o", "StrictHostKeyChecking=no"] in pairs


def test_dry_run_without_hinic3_checks_the_build(monkeypatch):
    _no_run(monkeypatch)
    result = deploy.deploy_host(HOST, "/root/dpdk", ["rel"], dry_run=True, restart=False)
    assert result.ok
    names = [s.name for s in result.steps]
    assert "check dpdk build (rel)" in names and "restart supervisor" not in names
    assert "libdpdk.pc" in " ".join(result.steps[names.index("check dpdk build (rel)")].command)


def test_dry_run_with_scp_only(monkeypatch):
    _no_run(monkeypatch)
    monkeypatch.setattr(deploy.shutil, "which",
                        lambda tool: "/usr/bin/scp" if tool == "scp" else None)
    result = deploy.deploy_host(HOST, "/root/dpdk", ["rel"], dry_run=True, restart=False)
    assert result.ok
    sync = [s for s in result.steps if s.name.startswith("sync")]
    assert len(sync) >= 3 and all(s.command[0] == "scp" for s in sync)
    assert all("root@10.0.0.1:/opt/pmdfuzz/src/" in s.command[-1]
               for s in result.steps if s.name.startswith("sync"))


def test_missing_tools(monkeypatch):
    monkeypatch.setattr(deploy.shutil, "which", lambda tool: None)
    with pytest.raises(deploy.DeployError, match="ssh is not installed"):
        deploy.deploy_host(HOST, "/root/dpdk", ["rel"])
    _tools(monkeypatch, names=("ssh",))
    with pytest.raises(deploy.DeployError, match="neither rsync nor scp"):
        deploy.deploy_host(HOST, "/root/dpdk", ["rel"])


def test_mock_without_the_pmd_repository(monkeypatch):
    _no_run(monkeypatch)
    result = deploy.deploy_host(HOST, "/root/dpdk", ["rel", "mock"], dry_run=True)
    assert not result.ok and "--hinic3" in result.message
    assert [s.name for s in result.steps][-1] == "build agent (rel)"


def test_no_builds(monkeypatch):
    _no_run(monkeypatch)
    result = deploy.deploy_host(HOST, "/root/dpdk", [], dry_run=True)
    assert not result.ok and result.steps == []


def test_failed_step_stops_the_deployment(monkeypatch):
    _tools(monkeypatch)
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if "build_agent.sh" in " ".join(command):
            return _completed(command, 2, stderr="cc: error: no such file")
        return _completed(command, 0)

    monkeypatch.setattr(deploy.subprocess, "run", fake_run)
    result = deploy.deploy_host(HOST, "/root/dpdk", ["rel"], restart=True)
    assert not result.ok
    assert "build agent (rel)" in result.message and "exit code 2" in result.message
    assert result.steps[-1].returncode == 2
    assert "cc: error" in result.steps[-1].output
    assert len(calls) == len(result.steps)      # nothing ran after the failure


def test_successful_deployment(monkeypatch):
    _tools(monkeypatch)
    monkeypatch.setattr(deploy.subprocess, "run",
                        lambda command, **kw: _completed(command, 0, "ok\n"))
    result = deploy.deploy_host(HOST, "/root/dpdk", ["rel", "asan"])
    assert result.ok and result.message == "deployed rel, asan to A"
    assert [s.name for s in result.steps][-1] == "restart supervisor"


def test_restart_failure(monkeypatch):
    _tools(monkeypatch)

    def fake_run(command, **kwargs):
        if command[-1] == "systemctl restart pmdfuzz-supervisor":
            return _completed(command, 1, stderr="Failed to restart: Access denied")
        return _completed(command, 0)

    monkeypatch.setattr(deploy.subprocess, "run", fake_run)
    result = deploy.deploy_host(HOST, "/root/dpdk", ["rel"])
    assert not result.ok and "could not restart" in result.message


def test_tool_disappears_at_run_time(monkeypatch):
    _tools(monkeypatch)

    def fake_run(command, **kwargs):
        raise FileNotFoundError(command[0])

    monkeypatch.setattr(deploy.subprocess, "run", fake_run)
    with pytest.raises(deploy.DeployError, match="is not installed"):
        deploy.deploy_host(HOST, "/root/dpdk", ["rel"])


def test_timeout_is_reported(monkeypatch):
    _tools(monkeypatch)

    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, 1)

    monkeypatch.setattr(deploy.subprocess, "run", fake_run)
    with pytest.raises(deploy.DeployError, match="timed out"):
        deploy.deploy_host(HOST, "/root/dpdk", ["rel"], timeout=1.0)


def test_supervisor_ctl(monkeypatch):
    with pytest.raises(ValueError):
        deploy.supervisor_ctl(HOST, "reload")
    assert deploy.supervisor_ctl(HOST, "status", dry_run=True) == (0, "(dry run)")
    _tools(monkeypatch)
    seen = []

    def fake_run(command, **kwargs):
        seen.append(command)
        return _completed(command, 0, "active\n")

    monkeypatch.setattr(deploy.subprocess, "run", fake_run)
    assert deploy.supervisor_ctl(HOST, "status") == (0, "active\n")
    assert seen[0][-1] == "systemctl status pmdfuzz-supervisor"
    assert deploy.supervisor_ctl(HOST, "stop")[0] == 0
    assert seen[1][-1] == "systemctl stop pmdfuzz-supervisor"


def test_supervisor_ctl_falls_back_without_systemd(monkeypatch):
    _tools(monkeypatch)
    seen = []

    def fake_run(command, **kwargs):
        seen.append(command)
        if len(seen) == 1:
            return _completed(command, 5, stderr="Failed to restart: Unit not found.")
        return _completed(command, 0)

    monkeypatch.setattr(deploy.subprocess, "run", fake_run)
    code, output = deploy.supervisor_ctl(HOST, "restart")
    assert code == 0 and "started without systemd" in output
    assert "nohup /opt/pmdfuzz/bin/pmdfuzz-supervisor --listen 0.0.0.0:5199" in seen[1][-1]


def test_supervisor_ctl_without_ssh(monkeypatch):
    monkeypatch.setattr(deploy.shutil, "which", lambda tool: None)
    with pytest.raises(deploy.DeployError, match="ssh is not installed"):
        deploy.supervisor_ctl(HOST, "status")
