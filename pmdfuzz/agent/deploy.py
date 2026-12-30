"""Build and install the agent on a test host over ssh.

Everything goes through ``ssh`` / ``scp`` / ``rsync`` as subprocesses: no
paramiko, and nothing but a shell on the far side. The build scripts live in
the repository and run on the host:

    scripts/build_dpdk.sh <dpdk-src-dir> <hinic3-repo-dir> <build-dir> [--asan] [--cov] [--mock]
    scripts/build_agent.sh <dpdk-pkgconfig-dir> <out-dir> [--asan] [--cov]
    scripts/build_mock.sh  <dpdk-src-dir> <hinic3-repo-dir> <build-dir>
    scripts/install_supervisor.sh <install-prefix>

``dpdk_tree`` is the DPDK source tree *on the host*. Its build directory is
``<dpdk_tree>/build`` for a plain build and ``<dpdk_tree>/build-<flavor>`` for
the asan, cov and mock flavors, so several flavors can coexist. When
``hinic3_repo`` is given the DPDK tree is (re)built with the PMD installed;
otherwise the build directory has to exist already.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field

from .inventory import HostSpec

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SYNC_DIRS = ("agent", "proto", "scripts")
SYNC_FILES = ("Makefile",)
ACTIONS = ("start", "stop", "restart", "status")


class DeployError(RuntimeError):
    """Deployment cannot proceed: a tool is missing or a step could not run."""


@dataclass
class Step:
    name: str
    command: list[str]
    returncode: int = 0
    output: str = ""


@dataclass
class DeployResult:
    host: str
    ok: bool = False
    steps: list[Step] = field(default_factory=list)
    builds: list[str] = field(default_factory=list)
    message: str = ""


def flavor_of(build: str) -> str:
    """Which build flavor a build id asks for: rel, asan, cov or mock."""
    name = build.lower()
    for flavor in ("asan", "cov", "mock"):
        if flavor in name:
            return flavor
    return "rel"


def dpdk_build_dir(dpdk_tree: str, flavor: str) -> str:
    return f"{dpdk_tree}/build" if flavor == "rel" else f"{dpdk_tree}/build-{flavor}"


def _ssh_base(host: HostSpec) -> list[str]:
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            *host.ssh_opts, host.ssh_target]


def _ssh_shell(host: HostSpec) -> str:
    return " ".join(shlex.quote(part) for part in _ssh_base(host))


def _run(step: Step, dry_run: bool, timeout: float) -> Step:
    if dry_run:
        step.output = "(dry run)"
        return step
    try:
        proc = subprocess.run(step.command, capture_output=True, text=True,
                              timeout=timeout)
    except FileNotFoundError as exc:
        raise DeployError(f"{step.name}: {step.command[0]} is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise DeployError(f"{step.name}: timed out after {timeout}s") from exc
    step.returncode = proc.returncode
    step.output = (proc.stdout or "") + (proc.stderr or "")
    return step


def _local(path: str) -> str:
    return path.replace(os.sep, "/")


def _sync_steps(host: HostSpec, remote_src: str) -> list[Step]:
    target = host.ssh_target
    steps = []
    if shutil.which("rsync"):
        for name in SYNC_DIRS:
            local = _local(os.path.join(REPO_ROOT, name)) + "/"
            steps.append(Step(f"sync {name}", [
                "rsync", "-az", "--delete", "-e", _ssh_shell(host),
                local, f"{target}:{remote_src}/{name}/"]))
        for name in SYNC_FILES:
            local = _local(os.path.join(REPO_ROOT, name))
            if os.path.exists(local):
                steps.append(Step(f"sync {name}", [
                    "rsync", "-az", "-e", _ssh_shell(host),
                    local, f"{target}:{remote_src}/{name}"]))
    elif shutil.which("scp"):
        for name in SYNC_DIRS:
            local = _local(os.path.join(REPO_ROOT, name))
            steps.append(Step(f"sync {name}", [
                "scp", "-r", *host.ssh_opts, local, f"{target}:{remote_src}/"]))
        for name in SYNC_FILES:
            local = _local(os.path.join(REPO_ROOT, name))
            if os.path.exists(local):
                steps.append(Step(f"sync {name}", [
                    "scp", *host.ssh_opts, local, f"{target}:{remote_src}/"]))
    else:
        raise DeployError("neither rsync nor scp is installed")
    return steps


def deploy_host(host: HostSpec, dpdk_tree: str, builds: list[str],
                remote_root: str = "/opt/pmdfuzz", dry_run: bool = False, *,
                hinic3_repo: str | None = None, timeout: float = 3600.0,
                restart: bool = True) -> DeployResult:
    """Sync the sources, build every requested build, install the supervisor.

    Stops at the first failing step; ``DeployResult.steps`` records what ran.
    Raises DeployError when a required tool is missing or cannot be started.
    """
    result = DeployResult(host=host.name, builds=list(builds))
    if not builds:
        result.message = "no builds requested"
        return result
    if not dry_run and shutil.which("ssh") is None:
        raise DeployError("ssh is not installed")

    remote_src = f"{remote_root}/src"
    steps = _sync_steps(host, remote_src)
    for build in builds:
        flavor = flavor_of(build)
        build_dir = dpdk_build_dir(dpdk_tree, flavor)
        if flavor == "mock" and not hinic3_repo:
            result.steps = steps
            result.message = "the mock build needs --hinic3 (the PMD source)"
            return result
        if hinic3_repo:
            cmd = (f"bash {remote_src}/scripts/build_dpdk.sh "
                   f"{shlex.quote(dpdk_tree)} {shlex.quote(hinic3_repo)} "
                   f"{shlex.quote(build_dir)}")
            if flavor != "rel":
                cmd += f" --{flavor}"
            steps.append(Step(f"build dpdk ({flavor})", _ssh_base(host) + [cmd]))
        else:
            pkgconfig = f"{build_dir}/pkgconfig/libdpdk.pc"
            steps.append(Step(f"check dpdk build ({flavor})", _ssh_base(host) + [
                f"test -f {shlex.quote(pkgconfig)} || "
                f"(echo 'missing {pkgconfig}; pass --hinic3 to build it' >&2; exit 1)"]))
        out_dir = f"{remote_root}/builds/{build}"
        if flavor == "mock":
            cmd = (f"bash {remote_src}/scripts/build_mock.sh "
                   f"{shlex.quote(dpdk_tree)} {shlex.quote(hinic3_repo)} "
                   f"{shlex.quote(build_dir)}")
        else:
            cmd = (f"bash {remote_src}/scripts/build_agent.sh "
                   f"{shlex.quote(build_dir + '/pkgconfig')} {shlex.quote(out_dir)}")
            if flavor != "rel":
                cmd += f" --{flavor}"
        steps.append(Step(f"build agent ({build})", _ssh_base(host) + [cmd]))
    steps.append(Step("install supervisor", _ssh_base(host) + [
        f"bash {remote_src}/scripts/install_supervisor.sh {shlex.quote(remote_root)}"]))

    for step in steps:
        _run(step, dry_run, timeout)
        result.steps.append(step)
        if step.returncode != 0:
            result.message = f"step '{step.name}' failed with exit code {step.returncode}"
            return result
    if restart:
        code, output = supervisor_ctl(host, "restart", dry_run=dry_run)
        step = Step("restart supervisor", _ssh_base(host) + ["systemctl restart pmdfuzz-supervisor"],
                    code, output)
        result.steps.append(step)
        if code != 0:
            result.message = f"could not restart the supervisor (exit code {code})"
            return result
    result.ok = True
    result.message = f"deployed {', '.join(builds)} to {host.name}"
    return result


def supervisor_ctl(host: HostSpec, action: str, dry_run: bool = False) -> tuple[int, str]:
    """systemctl <action> pmdfuzz-supervisor on the host.

    Without a usable systemd the supervisor is started in the background
    with nohup instead (start and restart only).
    """
    if action not in ACTIONS:
        raise ValueError(f"action must be one of {ACTIONS}, not {action!r}")
    command = _ssh_base(host) + [f"systemctl {action} pmdfuzz-supervisor"]
    if dry_run:
        return 0, "(dry run)"
    if shutil.which("ssh") is None:
        raise DeployError("ssh is not installed")
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=120)
    except FileNotFoundError as exc:
        raise DeployError("ssh is not installed") from exc
    except subprocess.TimeoutExpired:
        return 255, "ssh timed out"
    output = (proc.stdout or "") + (proc.stderr or "")
    no_systemd = ("not found" in output.lower() or "not been booted" in output.lower()
                  or proc.returncode == 127)
    if proc.returncode != 0 and no_systemd and action in ("start", "restart"):
        remote = (f"nohup {shlex.quote(host.supervisor)} "
                  f"--listen 0.0.0.0:{host.port} "
                  f">/tmp/pmdfuzz-supervisor.log 2>&1 &")
        try:
            proc = subprocess.run(_ssh_base(host) + [remote], capture_output=True,
                                  text=True, timeout=120)
        except subprocess.TimeoutExpired:
            return 255, "ssh timed out"
        output = ((proc.stdout or "") + (proc.stderr or "")
                  + "\nstarted without systemd; log: /tmp/pmdfuzz-supervisor.log")
    return proc.returncode, output
