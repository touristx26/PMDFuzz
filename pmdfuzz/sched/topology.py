"""Link groups: which ports exist, who can reach whom, who sends and who receives.

The console never learns how the cables are plugged. A link group is just a
set of ports the tester believes are on the same layer-2 path; ``probe``
measures which pairs really reach each other by sending tagged frames through
the normal send path and counting what every other port receives.
"""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .. import proto as P
from ..model import Case, MbufMeta, Pkt, PortCaps, Seg, TxSpec, next_case_id
from ..oracle.wire import ipv4_checksum

if TYPE_CHECKING:  # pragma: no cover - typing only
    from pmdfuzz.agent.client import WorkerClient
    from pmdfuzz.agent.inventory import GroupSpec, PortSpec

PROBE_LEN = 64          # bytes, enough for the tag and a sequence number
PROBE_TAG_OFF = 42      # after Ethernet + IPv4 + UDP
PROBE_WINDOW_US = 300_000
PROBE_SRC = b"\xc6\x12\x00\x01"      # 198.18.0.1
PROBE_DST = b"\xc6\x12\x00\xff"      # 198.18.0.255
BROADCAST = b"\xff\xff\xff\xff\xff\xff"


@dataclass
class Port:
    """One worker session: a DPDK port and the client that talks to it."""

    name: str
    spec: object            # PortSpec
    client: object          # WorkerClient
    caps: PortCaps

    @property
    def label(self) -> str:
        return f"{self.name} ({self.caps.pmd_name} {self.caps.bdf})".strip()

    @property
    def mock(self) -> bool:
        """True when the worker simulates the device: there is no wire behind it."""
        return bool(self.caps.flags & P.WF_MOCK)


@dataclass
class ProbeResult:
    """What one probe round measured: (sender, receiver) -> (sent, received)."""

    matrix: dict = field(default_factory=dict)
    sent: int = 0
    notes: list = field(default_factory=list)

    def reachable(self, sender: str, receiver: str) -> bool:
        sent, received = self.matrix.get((sender, receiver), (0, 0))
        return sent > 0 and received > 0

    def loss(self, sender: str, receiver: str) -> float:
        sent, received = self.matrix.get((sender, receiver), (0, 0))
        return 1.0 if sent == 0 else max(0.0, 1.0 - received / sent)

    def describe(self) -> str:
        rows = []
        for (sender, receiver), (sent, received) in sorted(self.matrix.items()):
            state = "ok" if received == sent else ("loss" if received else "no link")
            rows.append(f"{sender} -> {receiver}: {received}/{sent} {state}")
        rows += self.notes
        return "\n".join(rows)


def _mac_bytes(mac: str) -> bytes:
    try:
        raw = bytes.fromhex(mac.replace(":", "").replace("-", ""))
        if len(raw) == 6:
            return raw
    except ValueError:
        pass
    return b"\x02\x00\x00\x00\x00\x01"


def probe_frame(src_mac: bytes, seq: int) -> bytes:
    """A broadcast UDP frame with room for the tag and a sequence number."""
    payload_len = PROBE_LEN - PROBE_TAG_OFF
    udp = struct.pack(">HHHH", 40000 + seq % 1000, 40001, 8 + payload_len, 0)
    payload = b"\x00" * (payload_len - 4) + struct.pack(">I", seq & 0xFFFFFFFF)
    ip = bytes((0x45, 0)) + struct.pack(">HHHBBH", 20 + len(udp) + payload_len,
                                        seq & 0xFFFF, 0, 64, 17, 0) + PROBE_SRC + PROBE_DST
    ip = ip[:10] + struct.pack(">H", ipv4_checksum(ip)) + ip[12:]
    return BROADCAST + src_mac + b"\x08\x00" + ip + udp + payload


def probe_case(port: Port, n: int) -> Case:
    """The case that sends ``n`` probes from ``port``."""
    frame = probe_frame(_mac_bytes(port.caps.mac), 0)
    pkt = Pkt(segs=(Seg(frame),),
              meta=MbufMeta(l2_len=14, l3_len=20, l4_len=8),
              tag_off=PROBE_TAG_OFF, repeat=n)
    return Case(case_id=next_case_id(), pkts=(pkt,), tx=TxSpec(cycles=1),
                flags=P.CASE_F_SKIP_COV, name="probe")


class LinkGroup:
    """A set of ports on the same layer-2 path."""

    def __init__(self, spec: "GroupSpec", ports: list):
        self.spec = spec
        self.ports = list(ports)
        self._by_name = {p.name: p for p in self.ports}

    @property
    def name(self) -> str:
        return getattr(self.spec, "name", "")

    @property
    def mode(self) -> str:
        return getattr(self.spec, "mode", "pair")

    def port(self, name: str) -> Port:
        return self._by_name[name]

    def probe(self, n: int = 1000, timeout: float = 10.0) -> ProbeResult:
        """Send ``n`` tagged probes from every port; count what the others receive.

        Every port sends in turn, so the result is a full connectivity
        matrix. Ports must already be connected (see ``Session.open``).
        """
        result = ProbeResult(sent=n)
        if any(p.mock for p in self.ports):
            result.notes.append("mock ports have no wire: there is nothing to probe")
            return result
        if len(self.ports) < 2:
            result.notes.append("a single port cannot be probed; use loop or txonly mode")
            return result
        for sender in self.ports:
            case = probe_case(sender, n)
            receivers = [p for p in self.ports if p is not sender]
            rx_case = case.for_role(P.Role.RX, expect_pkts=n, timeout_us=PROBE_WINDOW_US)
            try:
                for p in receivers:
                    p.client.send_batch([rx_case])
                sender.client.send_batch([case.for_role(P.Role.TX)])
                sender.client.collect_batch(1, timeout)
                for p in receivers:
                    outcome = p.client.collect_batch(1, timeout)
                    received = sum(len(getattr(r, "rx", ()) or ()) for r in outcome.results)
                    result.matrix[(sender.name, p.name)] = (n, received)
                    if received == 0:
                        result.notes.append(f"{sender.name} -> {p.name}: nothing arrived")
                    elif received != n:
                        result.notes.append(
                            f"{sender.name} -> {p.name}: {n - received} of {n} lost")
            except Exception as exc:                # noqa: BLE001 - reported, not raised
                result.notes.append(f"{sender.name}: probe failed: {exc}")
        return result

    def choose(self, rng: random.Random, mode: str | None = None):
        """Pick ``(sender, receivers)`` for the next case.

        ``pair``: one sender and one other receiver. ``fanout``: one sender
        and every other port. ``loop``: one port that sends to itself.
        ``txonly``: one port and no receiver, for a send path with nothing
        to receive from. Mock ports never receive, so a mock sender gets no
        receivers at all.
        """
        mode = mode or self.mode
        ports = self.ports
        if all(p.mock for p in ports):
            return rng.choice(ports), []          # a mock port receives nothing
        if mode == "txonly":
            return rng.choice(ports), []
        if mode == "loop" or len(ports) == 1:
            port = rng.choice(ports)
            return port, [port]
        if mode == "fanout":
            sender = rng.choice(ports)
            return sender, [p for p in ports if p is not sender and not p.mock]
        sender = rng.choice(ports)
        others = [p for p in ports if p is not sender and not p.mock]
        return sender, [rng.choice(others)] if others else []
