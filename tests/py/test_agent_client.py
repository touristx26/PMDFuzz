"""Client round trips against the fake agent: every message type, events,
timeouts, crash and restart."""

from __future__ import annotations

import struct
import time

import pytest

from pmdfuzz import proto as P
from pmdfuzz.agent.client import (AgentDisconnected, AgentError, AgentTimeout,
                                  OpenRequest, SupervisorClient, WorkerClient)
from pmdfuzz.agent.fake import FakeHost, wire_frames
from pmdfuzz.model import Case, MbufMeta, Pkt, PortCfg, Seg, Truth

KEY = 0x0123456789ABCDEF


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _udp_frame(payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 1, 0, 64, 17, 0,
                     b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    return (b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
            + ip + struct.pack("!HHHH", 1000, 2000, udp_len, 0) + payload)


def _case(case_id: int, payload: bytes = b"payload............", **kw) -> Case:
    frame = _udp_frame(payload)
    pkt = Pkt(segs=(Seg(frame),), meta=MbufMeta(l2_len=14, l3_len=20, l4_len=8),
              tag_off=42,
              truth=Truth(l2_len=14, l3_len=20, l4_len=8, eth_type=0x0800,
                          ip_proto=17, payload_off=42))
    return Case(case_id=case_id, pkts=(pkt,), flags=P.CASE_F_CAPTURE_FULL, **kw)


@pytest.fixture
def host():
    fake = FakeHost(["A0", "B0"], seed=7)
    fake.start()
    yield fake
    fake.stop()


@pytest.fixture
def pair(host):
    addr, port = host.addr, host.port
    a = WorkerClient(addr, port, OpenRequest(port_bdf="A0"), "A0", timeout=5.0)
    b = WorkerClient(addr, port, OpenRequest(port_bdf="B0"), "B0", timeout=5.0)
    a.connect()
    b.connect()
    a.hello(KEY)
    b.hello(KEY)
    yield a, b
    a.close()
    b.close()


def _exchange(sender: WorkerClient, receiver: WorkerClient, case: Case):
    """Arm the receiver, send, and return (tx result, rx result)."""
    receiver.send_batch([case.for_role(P.Role.RX, expect_pkts=1, timeout_us=300000)])
    sender.send_batch([case])
    out_tx = sender.collect_batch(1, 5.0)
    out_rx = receiver.collect_batch(1, 5.0)
    assert out_tx.done and out_rx.done
    return out_tx.results[0], out_rx.results[0]


# ---- supervisor -------------------------------------------------------------

def test_host_session(host):
    addr, port = host.addr, host.port
    with SupervisorClient(addr, port, timeout=5.0) as sup:
        info = sup.host_info()
        assert info.hostname == "fake-host"
        assert info.build_ids() == ["rel"]
        devs = sup.list_pci()
        assert [d.bdf for d in devs] == ["0000:3b:00.0", "0000:3b:00.1"]
        assert all(d.is_huawei and d.dpdk_bound and d.link_up for d in devs)
        assert devs[0].mac == "00:19:e5:00:00:00"
        assert sup.recover(devs[0].bdf, int(P.RecoverLevel.FLR)) == (
            0, int(P.RecoverLevel.FLR), "fake: 0000:3b:00.0 recovery level 2 done")
        assert sup.ping() is True
        assert sup.drain_events() == []
    assert not sup.connected


def test_connect_refused():
    fake = FakeHost(["A0"])
    addr, port = fake.start()
    fake.stop()
    sup = SupervisorClient(addr, port, timeout=1.0)
    with pytest.raises(AgentError):
        sup.connect()


def test_bye_closes(host):
    addr, port = host.addr, host.port
    sup = SupervisorClient(addr, port, timeout=5.0)
    sup.connect()
    sup.bye()
    assert not sup.connected


# ---- worker session ---------------------------------------------------------

def test_open_unknown_port(host):
    addr, port = host.addr, host.port
    client = WorkerClient(addr, port, OpenRequest(port_bdf="Z9"), "Z9", timeout=5.0)
    with pytest.raises(AgentError, match="unknown port"):
        client.connect()
    assert not client.connected


def test_hello_reports_capabilities(host):
    addr, port = host.addr, host.port
    client = WorkerClient(addr, port, OpenRequest(port_bdf="A0"), "A0", timeout=5.0)
    ack = client.connect()
    assert ack.status == 0 and ack.epoch == 1
    caps = client.hello(KEY)
    assert caps.pmd_name == "net_hinic3"
    assert caps.is_hinic3 and caps.has_coverage and caps.has_canary
    assert caps.cov_map_size == P.COV_MAP_SIZE
    assert "TCP_TSO" in caps.tx_offload_names()
    assert "SCATTER" in caps.rx_offload_names()
    assert caps.abi.mbuf_tx["TX_IPV4"] == 1 << 55
    assert client.xstats[:2] == ["rx_packets", "rx_bytes"]
    assert client.ping() is True
    client.close()
    assert client.ping() is False


def test_configure_ok_and_rejected(pair):
    a, _b = pair
    ack, xstats = a.configure(PortCfg(mtu=9000, tx_offloads=1 << 5))
    assert ack.status == 0 and ack.reconfigured == 1
    assert ack.applied.mtu == 9000
    assert len(xstats) == 13
    ack, _ = a.configure(PortCfg(mtu=100))
    assert ack.status != 0 and ack.err == 22
    assert "mtu" in ack.message


def test_sync_exchange_carries_everything(pair):
    a, b = pair
    case = _case(1)
    tx, rx = _exchange(a, b, case)
    assert (tx.case_id, tx.status, tx.tx_sent, tx.tx_not_sent, tx.tx_freed) == (1, 0, 1, 0, 1)
    assert dict(tx.xstats)["tx_packets"] == 1
    assert tx.cov and all(isinstance(i, int) for i in tx.cov)
    assert tx.worker == "A0" and not tx.has_anomaly
    assert rx.rx_count == 1 and rx.worker == "B0"
    snap = rx.rx[0]
    assert snap.tagged and snap.tag_case == 1 and snap.tag_seq == 0 and snap.tag_off == 42
    assert snap.payload == wire_frames(case.pkts[0], 1, 0, KEY)[0]
    assert snap.payload_hash == P.fnv1a32(snap.payload)
    assert (snap.meta.l2_len, snap.meta.l3_len, snap.meta.l4_len) == (14, 20, 8)
    assert snap.meta.pkt_len == snap.payload_len == len(snap.payload)
    assert snap.meta.nb_segs == 1 and len(snap.segs) == 1
    assert snap.segs[0].data_off + snap.segs[0].data_len <= snap.segs[0].buf_len
    assert snap.flags & P.RX_F_TAG_OK and not (snap.flags & P.RX_F_TRUNCATED)
    assert dict(rx.xstats)["rx_bytes"] == len(snap.payload)


def test_payload_is_none_without_capture(pair):
    a, b = pair
    case = _case(2)
    case = case.with_(flags=0)
    _, rx = _exchange(a, b, case)
    snap = rx.rx[0]
    assert snap.payload is None and snap.flags & P.RX_F_TRUNCATED
    assert snap.payload_len == len(wire_frames(case.pkts[0], 2, 0, KEY)[0])


def test_batch_and_receive_window(pair):
    a, b = pair
    cases = [_case(10 + i) for i in range(4)]
    window = Case(case_id=100, role=P.Role.RX, tag_lo=10, tag_hi=13, expect_pkts=4,
                  timeout_us=500000, flags=P.CASE_F_CAPTURE_FULL)
    b.send_batch([window])
    a.send_batch(cases)
    out_tx = a.collect_batch(len(cases), 5.0)
    out_rx = b.collect_batch(1, 5.0)
    assert out_tx.done and [r.case_id for r in out_tx.results] == [10, 11, 12, 13]
    assert out_rx.done and out_rx.results[0].rx_count == 4
    assert sorted(s.tag_case for s in out_rx.results[0].rx) == [10, 11, 12, 13]


def test_collect_timeout_keeps_the_batch_in_flight(host, pair):
    a, _b = pair
    # the worker hangs on this case and stays dead for the rest of the test
    host.hang_at = 7
    host.hang_restart_delay = 60.0
    a.send_batch([_case(7)])
    with pytest.raises(AgentTimeout):
        a.collect_batch(1, 0.2)
    with pytest.raises(AgentTimeout):
        a.collect_batch(1, 0.1)
    with pytest.raises(AgentError, match="already in flight"):
        a.send_batch([_case(8)])


def test_send_batch_argument_checks(pair):
    a, _b = pair
    with pytest.raises(ValueError):
        a.send_batch([])
    with pytest.raises(AgentError, match="no batch in flight"):
        a.collect_batch(1, 0.1)


def test_crash_cancels_the_batch_and_restart_bumps_epoch(host):
    addr, port = host.addr, host.port
    host.crash_at = 40
    a = WorkerClient(addr, port, OpenRequest(port_bdf="A0"), "A0", timeout=5.0)
    a.connect()
    a.hello(KEY)
    epoch = a.epoch
    a.send_batch([_case(40)])
    with pytest.raises(AgentDisconnected):
        a.collect_batch(1, 5.0)
    events = a.drain_events()
    crash = [e for e in events if e.code == P.EventCode.WORKER_CRASH]
    assert crash and crash[0].case_id == 40 and "signal=11" in crash[0].text
    restarted = _wait_event(a, P.EventCode.WORKER_RESTARTED, events)
    assert restarted is not None and a.epoch == epoch + 1
    # the new worker knows nothing: say hello again, then it works
    a.hello(KEY)
    a.configure(PortCfg())
    a.send_batch([_case(41)])
    out = a.collect_batch(1, 5.0)
    assert out.done and out.results[0].tx_sent == 1
    a.close()


def test_hang_times_out_then_reports(host):
    addr, port = host.addr, host.port
    host.hang_at = 50
    host.hang_restart_delay = 0.1
    a = WorkerClient(addr, port, OpenRequest(port_bdf="A0"), "A0", timeout=5.0)
    a.connect()
    a.hello(KEY)
    a.send_batch([_case(50)])
    with pytest.raises(AgentTimeout):
        a.collect_batch(1, 0.1)
    seen: list = []
    assert _wait_event(a, P.EventCode.WORKER_HANG, seen) is not None
    assert _wait_event(a, P.EventCode.WORKER_RESTARTED, seen) is not None
    # the hang cancelled the outstanding batch, so the session is usable again
    a.hello(KEY)
    a.send_batch([_case(51)])
    out = a.collect_batch(1, 5.0)
    assert out.done and out.results[0].tx_sent == 1
    a.close()


def test_crash_without_restart_drops_the_session(host):
    addr, port = host.addr, host.port
    host.crash_at = 60
    host.crash_restart_delay = None
    a = WorkerClient(addr, port, OpenRequest(port_bdf="A0"), "A0", timeout=5.0)
    a.connect()
    a.hello(KEY)
    a.send_batch([_case(60)])
    with pytest.raises(AgentDisconnected):
        a.collect_batch(1, 5.0)
    assert any(e.code == P.EventCode.WORKER_CRASH for e in a.drain_events())
    a.close()
    b = WorkerClient(addr, port, OpenRequest(port_bdf="A0"), "A0", timeout=5.0)
    ack = b.connect()
    assert ack.status == 0 and ack.epoch == 2
    assert _wait_event(b, P.EventCode.WORKER_RESTARTED, b.drain_events()) is not None
    b.close()


def test_coverage_sync_and_get(host, pair):
    a, _b = pair
    bitmap = bytearray(P.COV_MAP_SIZE)
    for edge in (3, 100, 5000):
        bitmap[edge >> 3] |= 1 << (edge & 7)
    a.cov_sync(bytes(bitmap))
    assert a.cov_get() == bytes(bitmap)
    # the worker now reports only what the console has not seen
    host.cov = lambda case: [3, 100, 5000, 999]
    a.send_batch([_case(70)])
    out = a.collect_batch(1, 5.0)
    assert out.results[0].cov == [999]
    assert a.cov_get() != bytes(bitmap)
    a.send_batch([_case(71)])
    assert a.collect_batch(1, 5.0).results[0].cov == []


def test_stop_on_anomaly(host):
    addr, port = host.addr, host.port
    host.anomaly = int(P.AnomalyCode.CANARY)
    a = WorkerClient(addr, port, OpenRequest(port_bdf="A0"), "A0", timeout=5.0)
    a.connect()
    a.hello(KEY)
    first = _case(80).with_(flags=P.CASE_F_STOP_ON_ANOMALY | P.CASE_F_CAPTURE_FULL)
    a.send_batch([first, _case(81)])
    out = a.collect_batch(2, 5.0)
    assert out.done and [r.case_id for r in out.results] == [80]
    result = out.results[0]
    assert result.has_anomaly and result.status == P.Status.ANOMALY
    assert result.anomalies[0].code == P.AnomalyCode.CANARY
    assert result.anomalies[0].text == "injected by FakeHost"
    a.close()


def test_inject_role_is_unsupported(pair):
    a, _b = pair
    a.send_batch([Case(case_id=90, role=P.Role.INJECT)])
    out = a.collect_batch(1, 5.0)
    assert out.results[0].status == P.Status.ERROR
    assert out.results[0].anomalies[0].code == P.AnomalyCode.INTERNAL


def test_close_is_idempotent(pair):
    a, _b = pair
    a.close()
    a.close()
    with pytest.raises(AgentDisconnected):
        a.send_batch([_case(1)])


def _wait_event(client: WorkerClient, code: int, seen: list | None = None,
                timeout: float = 3.0):
    """The first event with ``code``, looking at ``seen`` and what arrives."""
    seen = [] if seen is None else seen
    deadline = time.monotonic() + timeout
    while True:
        for event in seen:
            if event.code == code:
                return event
        if time.monotonic() >= deadline:
            return None
        seen.extend(client.drain_events())
        time.sleep(0.02)
