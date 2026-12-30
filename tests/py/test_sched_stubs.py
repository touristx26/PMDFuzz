"""Helpers for the scheduler tests: a fake host, an inventory, cases, doubles."""

from __future__ import annotations

import struct

from pmdfuzz.abi import Abi
from pmdfuzz.agent import FakeHost, Inventory
from pmdfuzz.model import Case, MbufMeta, Pkt, PortCfg, Seg, Truth
from pmdfuzz.oracle import wire as W

ABI = Abi()


def inventory_for(host: FakeHost, ports=("A", "B"), mode: str = "pair",
                  group: str = "g") -> Inventory:
    """An inventory that points at a running fake host.

    The fake identifies its ports by name, so the name doubles as the BDF.
    """
    addr, port = host.start()
    return Inventory.from_dict({
        "hosts": {"h": {"addr": addr, "port": port}},
        "ports": {name: {"host": "h", "bdf": name} for name in ports},
        "groups": {group: {"ports": list(ports), "mode": mode}},
    })


def _tcp_frame(payload: bytes, flags: int = 0x18) -> bytes:
    l4 = struct.pack(">HHIIBBHHH", 1234, 80, 1000, 0, 0x50, flags, 0xFFFF, 0, 0) + payload
    ip = bytes((0x45, 0)) + struct.pack(">HHHBBH", 20 + len(l4), 1, 0x4000, 64, 6, 0) + \
        b"\x0a\x00\x00\x01" + b"\x0a\x00\x00\x02"
    ip = ip[:10] + struct.pack(">H", W.ipv4_checksum(ip)) + ip[12:]
    return b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00" + ip + l4


_TRUTH = Truth(l2_len=14, l3_len=20, l4_len=20, eth_type=0x0800, ip_proto=6, payload_off=54)


def tcp_case(case_id: int = 1, payload: bytes = b"A" * 40, tag: bool = True,
             cfg: PortCfg | None = None, **meta_kw) -> Case:
    """A one-packet TCP case with correct checksums."""
    meta = MbufMeta(l2_len=14, l3_len=20, l4_len=20, **meta_kw)
    pkt = Pkt(segs=(Seg(_tcp_frame(payload)),), meta=meta,
              tag_off=54 if tag else None, truth=_TRUTH)
    return Case(case_id=case_id, cfg=cfg or PortCfg(), pkts=(pkt,), name="tcp")


def tso_case(case_id: int = 1, payload: bytes = b"A" * 100, segsz: int = 40) -> Case:
    """A TCP segmentation case: the sender's hardware splits the payload."""
    meta = MbufMeta(l2_len=14, l3_len=20, l4_len=20, tso_segsz=segsz,
                    ol_flags=ABI.mask("mbuf_tx", ["TX_IPV4", "TX_IP_CKSUM",
                                                  "TX_TCP_CKSUM", "TX_TCP_SEG"]))
    cfg = PortCfg(tx_offloads=ABI.mask("tx_offload", ["IPV4_CKSUM", "TCP_CKSUM", "TCP_TSO"]))
    pkt = Pkt(segs=(Seg(_tcp_frame(payload)),), meta=meta, tag_off=54, truth=_TRUTH)
    return Case(case_id=case_id, cfg=cfg, pkts=(pkt,), name="tso")


class StubEngine:
    """Stands in for a MutationEngine; remembers what it was asked to mutate."""

    def __init__(self, change=None):
        self.calls: list = []          # ids of the cases it was asked to mutate
        self.cases: list = []          # the cases themselves
        self.change = change

    def mutate(self, case, caps=None, k=None):
        self.calls.append(case.case_id)
        self.cases.append(case)
        return self.change(case) if self.change else case


class StubStore:
    """Stands in for pmdfuzz.store.Store."""

    def __init__(self):
        self.runs: list = []
        self.cases: list = []
        self.results: list = []
        self.findings: list = []
        self.finished: list = []
        self.coverage: dict = {}

    def start_run(self, name, config):
        self.runs.append((name, config))
        return 7

    def add_case(self, run_id, case, origin):
        self.cases.append((run_id, case.case_id, origin))

    def add_result(self, run_id, result):
        self.results.append((run_id, result.case_id))

    def add_finding(self, run_id, finding):
        self.findings.append((run_id, finding))
        return len(self.findings)

    def add_coverage(self, run_id, ids):
        seen = self.coverage.setdefault(run_id, {})
        new = [i for i in ids if i not in seen]
        for i in ids:
            seen[i] = seen.get(i, 0) + 1
        return len(new)

    def finish_run(self, run_id, stats):
        self.finished.append((run_id, stats))


class StubCorpus:
    """Stands in for pmdfuzz.store.Corpus."""

    def __init__(self, cases=()):
        self._cases = list(cases)
        self.added: list = []

    def load_all(self):
        return list(self._cases)

    def add(self, case, reason):
        self.added.append((case.case_id, reason))
        return f"corpus/{case.case_id}"


class StubCrashes:
    """Stands in for pmdfuzz.store.CrashStore."""

    def __init__(self):
        self.added: list = []

    def add(self, kind, case, env, log, meta):
        self.added.append((kind, case, env, log, meta))
        return f"crash-{len(self.added)}"


class StubTriage:
    """Stands in for the pmdfuzz.triage module."""

    def __init__(self, confirm: bool = True, minimized=None):
        self._confirm = confirm
        self._minimized = minimized
        self.confirmed: list = []
        self.minimized: list = []
        self.bundles: list = []

    def confirm(self, session, case, n=3, kinds=None, caps=None):
        self.confirmed.append((case.case_id, kinds))
        return self._confirm

    def minimize(self, session, case, n=2, max_steps=200, kinds=None, caps=None):
        self.minimized.append(case.case_id)
        return self._minimized if self._minimized is not None else case

    def make_bundle(self, kind, case, session, env, log):
        self.bundles.append((kind, case.case_id))
        return case, {"kind": kind, "log": log}
