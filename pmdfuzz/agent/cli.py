"""Commands: ``hosts``, ``ports``, ``deploy``, ``selftest``."""

from __future__ import annotations

import argparse
import secrets
import struct
import sys
import time

from .. import proto as P
from ..model import Case, MbufMeta, Pkt, PortCfg, Seg, Truth
from . import deploy as deploy_mod
from .client import AgentDisconnected, AgentError, OpenRequest, SupervisorClient, WorkerClient
from .fake import FakeHost, wire_frames
from .inventory import Inventory


def _inventory(args) -> Inventory:
    return Inventory.load(args.inventory)


def _hosts(argv) -> int:
    ap = argparse.ArgumentParser(
        prog="pmdfuzz hosts",
        description="List the hosts of the inventory; with --check, query their supervisors.")
    ap.add_argument("-i", "--inventory", help="inventory file (default: $PMDFUZZ_INVENTORY)")
    ap.add_argument("--check", action="store_true", help="connect to each supervisor")
    args = ap.parse_args(argv)
    try:
        inv = _inventory(args)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"inventory: {exc}", file=sys.stderr)
        return 2
    for problem in inv.validate():
        print(f"warning: {problem}", file=sys.stderr)
    failed = 0
    for name, host in sorted(inv.hosts.items()):
        print(f"{name:<10} {host.ssh_target}:{host.port}  "
              f"builds: {', '.join(sorted(host.builds)) or '-'}")
        if not args.check:
            continue
        try:
            with SupervisorClient(host.addr, host.port, timeout=5.0) as sup:
                info = sup.host_info()
                print(f"           host {info.hostname} kernel {info.kernel} "
                      f"hugepages_free {info.hugepages_free} numa {info.numa_nodes}")
                print(f"           supervisor builds: {', '.join(info.build_ids()) or '-'}")
        except AgentError as exc:
            failed += 1
            print(f"           UNREACHABLE: {exc}")
    return 1 if failed else 0


def _ports(argv) -> int:
    ap = argparse.ArgumentParser(
        prog="pmdfuzz ports",
        description="List the ports of the inventory as the supervisors see them; "
                    "with --caps, open a worker for each and print its capabilities.")
    ap.add_argument("-i", "--inventory", help="inventory file (default: $PMDFUZZ_INVENTORY)")
    ap.add_argument("--host", help="only ports of this host")
    ap.add_argument("--caps", action="store_true", help="open a worker and print capabilities")
    ap.add_argument("--timeout", type=float, default=15.0)
    args = ap.parse_args(argv)
    try:
        inv = _inventory(args)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"inventory: {exc}", file=sys.stderr)
        return 2
    failed = 0
    for name, port in sorted(inv.ports.items()):
        if args.host and port.host != args.host:
            continue
        try:
            host = inv.host_of(name)
        except KeyError as exc:
            failed += 1
            print(f"{name}: {exc}")
            continue
        print(f"{name}: {port.bdf} on {port.host} ({host.addr}) build {port.build}")
        try:
            with SupervisorClient(host.addr, host.port, timeout=args.timeout) as sup:
                devs = sup.list_pci()
        except AgentError as exc:
            failed += 1
            print(f"   UNREACHABLE: {exc}")
            continue
        listed = [d for d in devs if d.bdf == port.bdf]
        if listed:
            for dev in listed:
                print(f"   {dev.describe()}")
        else:
            print("   not listed by the supervisor")
        if not args.caps:
            continue
        client = WorkerClient(host.addr, host.port, port.open, label=name,
                              timeout=args.timeout)
        try:
            client.connect()
            caps = client.hello(secrets.randbits(63))
            for line in caps.describe().splitlines():
                print(f"   {line}")
        except AgentError as exc:
            failed += 1
            print(f"   cannot open a worker: {exc}")
        finally:
            client.close()
    return 1 if failed else 0


def _deploy(argv) -> int:
    ap = argparse.ArgumentParser(
        prog="pmdfuzz deploy",
        description="Sync the agent sources to a host, build the requested builds "
                    "there and install the supervisor.")
    ap.add_argument("-i", "--inventory", help="inventory file (default: $PMDFUZZ_INVENTORY)")
    ap.add_argument("--host", required=True, help="host name from the inventory")
    ap.add_argument("--dpdk", required=True, help="DPDK source tree on the host")
    ap.add_argument("--builds", default="rel",
                    help="comma separated build ids; asan / cov / mock in a name select the flavor")
    ap.add_argument("--hinic3", help="hinic3 PMD repository on the host (builds DPDK with it)")
    ap.add_argument("--root", default="/opt/pmdfuzz", help="install prefix on the host")
    ap.add_argument("--dry-run", action="store_true", help="print the commands, run nothing")
    ap.add_argument("--no-restart", action="store_true", help="do not restart the supervisor")
    ap.add_argument("--timeout", type=float, default=3600.0)
    args = ap.parse_args(argv)
    try:
        inv = _inventory(args)
        host = inv.hosts[args.host]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"inventory: {exc}", file=sys.stderr)
        return 2
    builds = [b.strip() for b in args.builds.split(",") if b.strip()]
    try:
        result = deploy_mod.deploy_host(
            host, args.dpdk, builds, args.root, args.dry_run,
            hinic3_repo=args.hinic3, timeout=args.timeout, restart=not args.no_restart)
    except deploy_mod.DeployError as exc:
        print(f"deploy: {exc}", file=sys.stderr)
        return 2
    for step in result.steps:
        mark = "ok" if step.returncode == 0 else "FAIL"
        print(f"[{mark}] {step.name}: {' '.join(step.command)}")
        text = step.output.strip()
        if text and (step.returncode != 0 or args.dry_run):
            for line in text.splitlines():
                print(f"       {line}")
    print(result.message)
    return 0 if result.ok else 1


# ---- selftest ---------------------------------------------------------------

def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _udp_packet(payload: bytes) -> bytes:
    """Ethernet / IPv4 / UDP with valid checksums and the given payload."""
    udp_len = 8 + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 1, 0, 64, 17, 0,
                     b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    udp = struct.pack("!HHHH", 1000, 2000, udp_len, 0)
    return (b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
            + ip + udp + payload)


def _case(case_id: int, payload: bytes) -> Case:
    frame = _udp_packet(payload.ljust(20, b"."))      # room for the 16-byte tag
    return Case(
        case_id=case_id, cfg=PortCfg(),
        pkts=(Pkt(segs=(Seg(frame),),
                  meta=MbufMeta(l2_len=14, l3_len=20, l4_len=8), tag_off=42,
                  truth=Truth(l2_len=14, l3_len=20, l4_len=8, eth_type=0x0800,
                              ip_proto=17, payload_off=42)),),
        flags=P.CASE_F_CAPTURE_FULL, name=f"selftest-{case_id}")


def _selftest(argv) -> int:
    ap = argparse.ArgumentParser(
        prog="pmdfuzz selftest",
        description="Run the console end to end against the fake agent: host session, "
                    "worker sessions, a synchronous exchange both ways, a batch, "
                    "echo, and a crash with restart.")
    ap.add_argument("--cases", type=int, default=3, help="cases in the batch exchange")
    args = ap.parse_args(argv)

    host = FakeHost(["A0", "B0"], seed=1)
    addr, port = host.start()
    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"[{'ok' if ok else 'FAIL'}] {label}" + (f": {detail}" if detail else ""))
        if not ok:
            failures.append(label)

    try:
        with SupervisorClient(addr, port, timeout=5.0) as sup:
            info = sup.host_info()
            devs = sup.list_pci()
            status, level_done, message = sup.recover(devs[0].bdf, int(P.RecoverLevel.RESTART))
            check("host session", info.hostname == "fake-host" and len(devs) == 2
                  and status == 0 and level_done == int(P.RecoverLevel.RESTART),
                  f"{len(devs)} PCI devices, recover: {message}")

        a = WorkerClient(addr, port, OpenRequest(port_bdf="A0"), "A0", timeout=5.0)
        b = WorkerClient(addr, port, OpenRequest(port_bdf="B0"), "B0", timeout=5.0)
        try:
            a.connect()
            b.connect()
            key = secrets.randbits(63)
            caps_a = a.hello(key)
            caps_b = b.hello(key)
            check("worker sessions", caps_a.pmd_name == "net_hinic3" and caps_b.has_coverage,
                  f"{caps_a.pmd_name}, {len(caps_a.xstats)} xstats, "
                  f"tx offloads {len(caps_a.tx_offload_names())}")
            ack, xstats = a.configure(PortCfg())
            b.configure(PortCfg())
            check("configure", ack.status == 0 and len(xstats) > 0,
                  f"reconfigured={ack.reconfigured}, {len(xstats)} xstats")

            # synchronous exchange, both directions
            for sender, receiver, case_id in ((a, b, 1), (b, a, 2)):
                case = _case(case_id, b"selftest-" + str(case_id).encode())
                receiver.send_batch([case.for_role(P.Role.RX, expect_pkts=1,
                                                   timeout_us=300000)])
                sender.send_batch([case])
                out_tx = sender.collect_batch(1, 5.0)
                out_rx = receiver.collect_batch(1, 5.0)
                tx, rx = out_tx.results[0], out_rx.results[0]
                snap = rx.rx[0] if rx.rx else None
                expected = wire_frames(case.pkts[0], case_id, 0, key)[0]
                ok = (out_tx.done and out_rx.done and tx.tx_sent == 1 and rx.rx_count == 1
                      and snap is not None and snap.tag_case == case_id
                      and snap.payload == expected
                      and (snap.meta.l2_len, snap.meta.l3_len, snap.meta.l4_len) == (14, 20, 8))
                check(f"sync {sender.label} -> {receiver.label}", ok,
                      f"sent {tx.tx_sent}, received {rx.rx_count}, "
                      f"tag at {snap.tag_off if snap else None}")

            # one batch from A, one receive window on B covering the whole batch
            cases = [_case(10 + i, b"batch-%d" % i) for i in range(max(args.cases, 1))]
            window = Case(case_id=100, role=P.Role.RX, tag_lo=cases[0].case_id,
                          tag_hi=cases[-1].case_id, expect_pkts=len(cases),
                          timeout_us=500000, flags=P.CASE_F_CAPTURE_FULL)
            b.send_batch([window])
            a.send_batch(cases)
            out_tx = a.collect_batch(len(cases), 5.0)
            out_rx = b.collect_batch(1, 5.0)
            tags = sorted(s.tag_case for s in out_rx.results[0].rx) if out_rx.results else []
            check("batch A -> B",
                  out_tx.done and len(out_tx.results) == len(cases)
                  and out_rx.results and out_rx.results[0].rx_count == len(cases)
                  and tags == [c.case_id for c in cases],
                  f"{len(out_tx.results)} results, received tags {tags}")

            # echo: A sends and receives, B returns what it received
            echo_case = _case(30, b"echo")
            b.send_batch([echo_case.for_role(P.Role.ECHO, expect_pkts=1,
                                             timeout_us=300000)])
            a.send_batch([echo_case.for_role(P.Role.TX_RX, expect_pkts=1,
                                             timeout_us=300000)])
            out_a = a.collect_batch(1, 5.0)
            out_b = b.collect_batch(1, 5.0)
            ra = out_a.results[0] if out_a.results else None
            rb = out_b.results[0] if out_b.results else None
            check("echo through B",
                  ra is not None and rb is not None and ra.tx_sent == 1
                  and ra.rx_count == 1 and rb.rx_count == 1 and rb.tx_sent == 1,
                  f"A sent {ra.tx_sent if ra else 0} and received "
                  f"{ra.rx_count if ra else 0}; B received "
                  f"{rb.rx_count if rb else 0} and sent {rb.tx_sent if rb else 0}")

            # crash and restart
            host.crash_at = 40
            epoch_before = a.epoch
            a.send_batch([_case(40, b"crash")])
            crashed = False
            try:
                a.collect_batch(1, 2.0)
            except AgentDisconnected:
                crashed = True
            except AgentError as exc:
                check("crash", False, f"unexpected error: {exc}")
            events = a.drain_events()
            crash_events = [e for e in events if e.code == P.EventCode.WORKER_CRASH]
            check("crash", crashed and crash_events and crash_events[0].case_id == 40,
                  crash_events[0].text if crash_events else "no WORKER_CRASH event")
            restarted = None
            deadline = time.monotonic() + 3.0
            while restarted is None and time.monotonic() < deadline:
                for event in a.drain_events():
                    if event.code == P.EventCode.WORKER_RESTARTED:
                        restarted = event
                if restarted is None:
                    time.sleep(0.05)
            check("restart", restarted is not None and a.epoch > epoch_before,
                  f"epoch {epoch_before} -> {a.epoch}")
            a.hello(key)
            a.configure(PortCfg())
            a.send_batch([_case(41, b"after-restart")])
            out = a.collect_batch(1, 5.0)
            check("case after restart", out.done and out.results[0].tx_sent == 1,
                  f"status {out.results[0].status if out.results else None}")
            check("ping", a.ping() and b.ping())
        finally:
            a.close()
            b.close()
    finally:
        host.stop()
    print(f"selftest {'failed: ' + ', '.join(failures) if failures else 'passed'}")
    return 1 if failures else 0


def main(command: str, argv: list[str]) -> int:
    handlers = {"hosts": _hosts, "ports": _ports, "deploy": _deploy,
                "selftest": _selftest}
    try:
        return handlers[command](argv)
    except KeyboardInterrupt:
        return 130
