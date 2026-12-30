"""Console side of the wire protocol: supervisor and worker clients.

One background reader thread per connection feeds a queue of frames. Replies
are matched to requests by the frame's ``seq``; frames the console did not ask
for (events, log lines) are turned into :class:`Event` objects and collected
in ``events``. Every blocking wait has a timeout.
"""

from __future__ import annotations

import itertools
import json
import queue
import select
import socket
import struct
import threading
import time
from dataclasses import dataclass, field

from .. import proto as P
from .. import wire
from ..model import Case, HostInfo, MbufMeta, PciDevice, PortCaps, PortCfg


class AgentError(Exception):
    """The agent refused a request, or the connection failed."""


class AgentTimeout(AgentError, TimeoutError):
    """No reply arrived in time."""


class AgentDisconnected(AgentError):
    """The connection was closed by the peer."""


# ---- data -------------------------------------------------------------------

@dataclass
class OpenRequest:
    """What to ask the supervisor for when opening a worker session."""

    flags: int = 0
    watchdog_ms: int = 30000
    lcore: int = 0
    mempool_mbufs: int = 0
    mempool_cache: int = 0
    data_room_size: int = 0
    priv_size: int = 0
    port_bdf: str = ""
    build_id: str = "rel"
    eal_extra: str = ""

    def encode(self) -> bytes:
        return P.encode_open_req(
            flags=self.flags, watchdog_ms=self.watchdog_ms, lcore=self.lcore,
            mempool_mbufs=self.mempool_mbufs, mempool_cache=self.mempool_cache,
            data_room_size=self.data_room_size, priv_size=self.priv_size,
            port_bdf=self.port_bdf, build_id=self.build_id,
            eal_extra=self.eal_extra)


@dataclass
class Anomaly:
    code: int
    severity: int
    text: str


@dataclass
class OpResult:
    opcode: int
    status: int
    data: bytes


@dataclass
class RxSeg:
    data_off: int
    data_len: int
    buf_len: int


@dataclass
class RxSnap:
    """One received packet as the worker's receive path saw it."""

    meta: MbufMeta
    tag_case: int
    tag_seq: int
    tag_off: int | None
    rx_ns: int
    payload_len: int
    payload_hash: int
    segs: list[RxSeg]
    payload: bytes | None      # None when the worker did not capture the bytes
    queue: int
    flags: int

    @property
    def tagged(self) -> bool:
        return self.tag_off is not None


@dataclass
class CaseResult:
    case_id: int
    status: int
    flags: int
    elapsed_us: int
    tx_sent: int
    tx_not_sent: int
    tx_freed: int
    rx_count: int
    ops: list[OpResult] = field(default_factory=list)
    anomalies: list[Anomaly] = field(default_factory=list)
    xstats: list[tuple[str, int]] = field(default_factory=list)
    cov: list[int] = field(default_factory=list)
    rx: list[RxSnap] = field(default_factory=list)
    worker: str = ""

    @property
    def has_anomaly(self) -> bool:
        return bool(self.anomalies) or self.status == P.Status.ANOMALY


@dataclass
class Event:
    code: int
    epoch: int
    case_id: int
    text: str
    worker: str


@dataclass
class BatchOutcome:
    results: list[CaseResult]
    done: bool
    events: list[Event]


# ---- frame connection -------------------------------------------------------

def _msg_name(msg_type: int) -> str:
    try:
        return P.MsgType(msg_type).name
    except ValueError:
        return f"MSG_{msg_type}"


def _connect(addr: str, port: int, timeout: float) -> socket.socket:
    try:
        sock = socket.create_connection((addr, port), timeout=timeout)
    except OSError as exc:
        raise AgentError(f"cannot connect to {addr}:{port}: {exc}") from exc
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    sock.settimeout(timeout)
    return sock


class FrameConn:
    """A socket that speaks frames: blocking sends, a reader thread, a queue."""

    def __init__(self, sock: socket.socket, label: str = "", timeout: float = 10.0,
                 on_event=None):
        self._sock = sock
        self._timeout = timeout
        self._on_event = on_event
        self._send_lock = threading.Lock()
        self._seq = itertools.count(1)
        self._pending: dict[int, queue.Queue] = {}
        self._pending_lock = threading.Lock()
        self._closing = threading.Event()
        self._buf = bytearray()
        self._reader = threading.Thread(target=self._read_loop,
                                        name=f"pmdfuzz-reader-{label}",
                                        daemon=True)
        self._reader.start()

    # -- reader ---------------------------------------------------------------

    def _read_loop(self) -> None:
        sock = self._sock
        try:
            while not self._closing.is_set():
                try:
                    ready, _, _ = select.select([sock], [], [], 0.25)
                except (OSError, ValueError):
                    break
                if not ready:
                    continue
                try:
                    data = sock.recv(65536)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    break
                self._buf += data
                if not self._drain():
                    break
        except BaseException as exc:      # never let the thread die silently
            self._fail(AgentError(f"reader failed: {exc!r}"))
        else:
            self._fail(AgentDisconnected("connection closed by the agent"))
        finally:
            self._closing.set()

    def _drain(self) -> bool:
        """Move complete frames out of the buffer. False on a protocol error."""
        buf = self._buf
        hdr_size = P.S_FRAME_HDR.size
        while True:
            if len(buf) < hdr_size:
                return True
            try:
                msg_type, seq, length = P.unpack_frame_header(bytes(buf[:hdr_size]))
            except P.ProtoError as exc:
                self._fail(AgentError(f"protocol error: {exc}"))
                return False
            total = hdr_size + length
            if len(buf) < total:
                return True
            payload = bytes(buf[hdr_size:total])
            del buf[:total]
            self._dispatch(msg_type, seq, payload)

    def _dispatch(self, msg_type: int, seq: int, payload: bytes) -> None:
        if seq:
            with self._pending_lock:
                q = self._pending.get(seq)
            if q is not None:
                q.put((msg_type, payload))
                return
        if self._on_event is not None:
            self._on_event(msg_type, payload)

    def _fail(self, exc: BaseException) -> None:
        with self._pending_lock:
            queues = list(self._pending.values())
            self._pending.clear()
        for q in queues:
            q.put((None, exc))

    # -- sending --------------------------------------------------------------

    def send(self, msg_type: int, seq: int, payload: bytes = b"") -> None:
        frame = P.pack_frame(msg_type, seq, payload)
        with self._send_lock:
            if self._closing.is_set():
                raise AgentDisconnected("connection is closed")
            try:
                self._sock.sendall(frame)
            except socket.timeout as exc:
                self._abort()
                raise AgentTimeout(
                    f"send of {_msg_name(msg_type)} ({len(frame)} bytes) timed out"
                ) from exc
            except OSError as exc:
                self._abort()
                raise AgentDisconnected(f"send failed: {exc}") from exc

    def _abort(self) -> None:
        """Drop the connection after an I/O error: the stream is unusable."""
        self._closing.set()
        for close in (lambda: self._sock.shutdown(socket.SHUT_RDWR), self._sock.close):
            try:
                close()
            except OSError:
                pass

    def allocate(self) -> tuple[int, queue.Queue]:
        """Reserve a sequence number and the queue its replies arrive on."""
        seq = next(self._seq)
        q: queue.Queue = queue.Queue()
        with self._pending_lock:
            self._pending[seq] = q
        return seq, q

    def release(self, seq: int) -> None:
        with self._pending_lock:
            self._pending.pop(seq, None)

    def request(self, msg_type: int, payload: bytes = b"", timeout: float | None = None,
                expect: int | None = None) -> tuple[int, bytes]:
        """Send a frame and wait for the reply with the same sequence number."""
        timeout = self._timeout if timeout is None else timeout
        seq, q = self.allocate()
        try:
            self.send(msg_type, seq, payload)
            try:
                rtype, rpayload = q.get(timeout=timeout)
            except queue.Empty:
                raise AgentTimeout(
                    f"no reply to {_msg_name(msg_type)} within {timeout}s") from None
            if rtype is None:
                raise rpayload
            if expect is not None and rtype != expect:
                raise AgentError(
                    f"unexpected reply {_msg_name(rtype)} to {_msg_name(msg_type)}")
            return rtype, rpayload
        finally:
            self.release(seq)

    # -- lifecycle ------------------------------------------------------------

    @property
    def closed(self) -> bool:
        return self._closing.is_set()

    def close(self) -> None:
        self._closing.set()
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass
        if self._reader.is_alive() and threading.current_thread() is not self._reader:
            self._reader.join(timeout=2.0)
        self._fail(AgentDisconnected("connection closed by the console"))


def _event_from_frame(msg_type: int, payload: bytes, worker: str) -> Event:
    if msg_type == P.MsgType.EVENT:
        hdr, text = P.decode_event(payload)
        return Event(code=hdr.code, epoch=hdr.epoch, case_id=hdr.case_id,
                     text=text, worker=worker)
    if msg_type == P.MsgType.HOST_LOG:
        return Event(code=int(P.EventCode.LOG), epoch=0, case_id=0,
                     text=payload.decode("utf-8", "replace"), worker=worker)
    return Event(code=0, epoch=0, case_id=0,
                 text=f"unsolicited {_msg_name(msg_type)} ({len(payload)} bytes)",
                 worker=worker)


# ---- supervisor -------------------------------------------------------------

class SupervisorClient:
    """Host-level session: host information, PCI listing, device recovery."""

    def __init__(self, addr: str, port: int = 5199, timeout: float = 10.0):
        self.addr = addr
        self.port = port
        self.timeout = timeout
        self._conn: FrameConn | None = None
        self._info: HostInfo | None = None
        self._events: list[tuple[int, bytes]] = []
        self._events_lock = threading.Lock()

    def connect(self) -> None:
        """Open the session. The supervisor expects HOST_HELLO first."""
        if self._conn is not None:
            return
        sock = _connect(self.addr, self.port, self.timeout)
        conn = FrameConn(sock, f"{self.addr}:{self.port}", self.timeout,
                         on_event=self._on_event)
        try:
            self._info = self._parse_info(
                conn.request(P.MsgType.HOST_HELLO, P.encode_host_hello(),
                             self.timeout, P.MsgType.HOST_INFO)[1])
        except BaseException:
            conn.close()
            raise
        self._conn = conn

    def _on_event(self, msg_type: int, payload: bytes) -> None:
        with self._events_lock:
            self._events.append((msg_type, payload))

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> "SupervisorClient":
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @property
    def connected(self) -> bool:
        return self._conn is not None and not self._conn.closed

    def _request(self, msg_type: int, payload: bytes = b"", expect: int | None = None):
        if self._conn is None:
            self.connect()
        return self._conn.request(msg_type, payload, self.timeout, expect)

    def _parse_info(self, payload: bytes) -> HostInfo:
        try:
            obj = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise AgentError(f"bad HOST_INFO: {exc}") from exc
        if not isinstance(obj, dict):
            raise AgentError("HOST_INFO is not a JSON object")
        return HostInfo.from_json(obj)

    def host_info(self) -> HostInfo:
        """What the supervisor reported when the session was opened."""
        if self._conn is None:
            self.connect()
        if self._info is None:
            _, payload = self._request(P.MsgType.HOST_HELLO, P.encode_host_hello(),
                                       P.MsgType.HOST_INFO)
            self._info = self._parse_info(payload)
        return self._info

    def list_pci(self) -> list[PciDevice]:
        _, payload = self._request(P.MsgType.LIST_PCI, b"", P.MsgType.PCI_LIST)
        try:
            devs = P.decode_pci_list(payload)
        except P.ProtoError as exc:
            raise AgentError(f"bad PCI_LIST: {exc}") from exc
        return [PciDevice.from_wire(d) for d in devs]

    def recover(self, bdf: str, level: int, session_id: int = 0) -> tuple[int, int, str]:
        _, payload = self._request(
            P.MsgType.RECOVER, P.encode_recover_req(bdf, int(level), session_id),
            P.MsgType.RECOVER_ACK)
        return P.decode_recover_ack(payload)

    def ping(self) -> bool:
        try:
            self._request(P.MsgType.PING, b"", P.MsgType.PONG)
            return True
        except AgentError:
            return False

    def bye(self) -> None:
        """Ask the supervisor to exit, then close."""
        if self._conn is not None and not self._conn.closed:
            try:
                self._conn.send(P.MsgType.HOST_BYE, 0)
            except AgentError:
                pass
        self.close()

    def drain_events(self) -> list[Event]:
        with self._events_lock:
            raw, self._events = self._events, []
        return [_event_from_frame(t, p, "host") for t, p in raw]


# ---- worker -----------------------------------------------------------------

class WorkerClient:
    """One worker session: one DPDK port (or one simulated port).

    ``connect`` opens the session through the supervisor; everything after
    that is relayed to the worker. When the supervisor reports
    ``WORKER_RESTARTED`` the client bumps ``epoch`` and keeps the session;
    re-running HELLO / CONFIGURE / COV_SYNC is the session layer's job.
    """

    def __init__(self, addr: str, port: int, req: OpenRequest, label: str = "",
                 timeout: float = 10.0):
        self.addr = addr
        self.port = port
        self.req = req
        self.label = label or req.port_bdf
        self.timeout = timeout
        self.epoch = 0
        self.session_id = 0
        self.caps: PortCaps | None = None
        self.xstats: list[str] = []
        self.events: list[Event] = []
        self._events_lock = threading.Lock()
        self._conn: FrameConn | None = None
        self._batch: tuple[int, queue.Queue, int] | None = None
        self._batch_lock = threading.Lock()

    # -- lifecycle ------------------------------------------------------------

    def connect(self) -> P.OpenAckWire:
        if self._conn is not None:
            raise AgentError("already connected")
        sock = _connect(self.addr, self.port, self.timeout)
        conn = FrameConn(sock, self.label, self.timeout, on_event=self._on_event)
        try:
            _, reply = conn.request(P.MsgType.OPEN, self.req.encode(), self.timeout,
                                    P.MsgType.OPEN_ACK)
        except BaseException:
            conn.close()
            raise
        ack = P.decode_open_ack(reply)
        if ack.status != 0:
            conn.close()
            raise AgentError(f"OPEN refused for {self.req.port_bdf!r}: {ack.message}")
        self._conn = conn
        self.session_id = ack.session_id
        self.epoch = ack.epoch
        return ack

    @property
    def connected(self) -> bool:
        return self._conn is not None and not self._conn.closed

    def close(self) -> None:
        conn, self._conn = self._conn, None
        self._batch = None
        if conn is None:
            return
        try:
            if not conn.closed:
                conn.send(P.MsgType.CLOSE, 0)
        except AgentError:
            pass
        conn.close()

    def __enter__(self) -> "WorkerClient":
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- events ---------------------------------------------------------------

    def _on_event(self, msg_type: int, payload: bytes) -> None:
        try:
            event = _event_from_frame(msg_type, payload, self.label)
        except (P.ProtoError, struct.error):
            return
        if event.code == P.EventCode.WORKER_RESTARTED:
            self.epoch = event.epoch
        elif event.code in (P.EventCode.WORKER_CRASH, P.EventCode.WORKER_HANG):
            # the worker that owned the batch is gone; its results will never come
            self._cancel_batch(f"{self.label}: {event.text}")
        with self._events_lock:
            self.events.append(event)

    def _cancel_batch(self, reason: str) -> None:
        with self._batch_lock:
            batch, self._batch = self._batch, None
        if batch is None:
            return
        seq, q, _n = batch
        if self._conn is not None:
            self._conn.release(seq)
        q.put((None, AgentDisconnected(reason)))

    def drain_events(self) -> list[Event]:
        with self._events_lock:
            out, self.events = self.events, []
        return out

    # -- messages -------------------------------------------------------------

    def _request(self, msg_type: int, payload: bytes = b"", expect: int | None = None,
                 timeout: float | None = None):
        if self._conn is None:
            raise AgentDisconnected(f"{self.label}: not connected")
        return self._conn.request(msg_type, payload, timeout, expect)

    def hello(self, tag_key: int, want_cov: bool = True) -> PortCaps:
        flags = P.HELLO_F_WANT_COV if want_cov else 0
        _, reply = self._request(P.MsgType.HELLO, P.encode_hello(flags, tag_key),
                                 P.MsgType.HELLO_ACK)
        try:
            info, flag_table, xstats = P.decode_worker_info(reply)
        except P.ProtoError as exc:
            raise AgentError(f"bad HELLO_ACK: {exc}") from exc
        self.caps = PortCaps.from_hello(info, flag_table, xstats)
        self.xstats = xstats
        return self.caps

    def configure(self, cfg: PortCfg) -> tuple[P.ConfigureAckWire, list[str]]:
        _, reply = self._request(P.MsgType.CONFIGURE,
                                 P.encode_port_cfg(wire.cfg_to_wire(cfg)),
                                 P.MsgType.CONFIGURE_ACK)
        try:
            ack, xstats = P.decode_configure_ack(reply)
        except P.ProtoError as exc:
            raise AgentError(f"bad CONFIGURE_ACK: {exc}") from exc
        if xstats:
            self.xstats = xstats
        return ack, list(self.xstats)

    def send_batch(self, cases: list[Case]) -> None:
        """Send a batch of cases. Collect the results with collect_batch."""
        if self._conn is None:
            raise AgentDisconnected(f"{self.label}: not connected")
        if not cases:
            raise ValueError("empty batch")
        payload = wire.encode_batch(cases)
        with self._batch_lock:
            if self._batch is not None:
                raise AgentError(f"{self.label}: a batch is already in flight")
            seq, q = self._conn.allocate()
            try:
                self._conn.send(P.MsgType.CASE_BATCH, seq, payload)
            except BaseException:
                self._conn.release(seq)
                raise
            self._batch = (seq, q, len(cases))

    def collect_batch(self, n_cases: int, timeout: float, grace: float = 1.0) -> BatchOutcome:
        """Wait for up to ``n_cases`` results or BATCH_DONE.

        Raises AgentTimeout when nothing arrives in time; the batch stays in
        flight so the caller may call again. Raises AgentDisconnected at once
        when the worker crashes or hangs with the batch outstanding. Events
        received meanwhile are returned and removed from ``events``.

        A worker ends every batch with BATCH_DONE. When the last result has
        arrived, the client waits up to ``grace`` seconds for it so that the
        session is clean for the next batch; ``done`` says whether it came.
        """
        if self._conn is None:
            raise AgentDisconnected(f"{self.label}: not connected")
        with self._batch_lock:
            batch = self._batch
        if batch is None:
            raise AgentError(f"{self.label}: no batch in flight")
        seq, q, _sent = batch
        deadline = time.monotonic() + timeout
        results: list[CaseResult] = []
        done = False
        try:
            while len(results) < n_cases and not done:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AgentTimeout(
                        f"{self.label}: {len(results)}/{n_cases} results after {timeout}s")
                try:
                    msg_type, payload = q.get(timeout=remaining)
                except queue.Empty:
                    raise AgentTimeout(
                        f"{self.label}: {len(results)}/{n_cases} results after {timeout}s"
                    ) from None
                if msg_type is None:
                    raise payload
                if msg_type == P.MsgType.CASE_RESULT:
                    results.append(self._parse_result(payload))
                elif msg_type == P.MsgType.BATCH_DONE:
                    done = True
                else:
                    self._on_event(msg_type, payload)
            if not done and results:
                try:
                    msg_type, payload = q.get(timeout=grace)
                except queue.Empty:
                    pass
                else:
                    if msg_type is None:
                        raise payload
                    if msg_type == P.MsgType.BATCH_DONE:
                        done = True
                    else:
                        self._on_event(msg_type, payload)
        except AgentTimeout:
            raise                      # the batch stays in flight; call again
        except BaseException:
            self._drop_batch(batch)
            raise
        self._drop_batch(batch)
        return BatchOutcome(results=results, done=done, events=self.drain_events())

    def _drop_batch(self, batch) -> None:
        with self._batch_lock:
            if self._batch is batch:
                self._batch = None
        if self._conn is not None:
            self._conn.release(batch[0])

    def cov_sync(self, bitmap: bytes) -> None:
        """Give the worker the console's global coverage map."""
        self._request(P.MsgType.COV_SYNC, bitmap, P.MsgType.COV_SYNC_ACK)

    def cov_get(self) -> bytes:
        """The worker's own coverage map."""
        _, reply = self._request(P.MsgType.COV_GET, b"", P.MsgType.COV_DATA)
        return reply

    def ping(self) -> bool:
        try:
            self._request(P.MsgType.PING, b"", P.MsgType.PONG)
            return True
        except AgentError:
            return False

    # -- parsing --------------------------------------------------------------

    def _parse_result(self, payload: bytes) -> CaseResult:
        try:
            raw = P.decode_case_result(payload)
        except P.ProtoError as exc:
            raise AgentError(f"{self.label}: bad CASE_RESULT: {exc}") from exc
        hdr = raw["hdr"]
        names = self.xstats
        result = CaseResult(
            case_id=hdr.case_id, status=hdr.status, flags=hdr.flags,
            elapsed_us=hdr.elapsed_us, tx_sent=hdr.tx_sent,
            tx_not_sent=hdr.tx_not_sent, tx_freed=hdr.tx_freed,
            rx_count=hdr.rx_count, worker=self.label,
            ops=[OpResult(o.opcode, o.status, data) for o, data in raw["ops"]],
            anomalies=[Anomaly(a.code, a.severity, text)
                       for a, text in raw["anomalies"]],
            xstats=[(names[x.id] if x.id < len(names) else f"xstat_{x.id}", x.delta)
                    for x in raw["xstats"]],
            cov=list(raw["cov"]))
        for snap, segs, payload_bytes in raw["rx"]:
            truncated = bool(snap.flags & P.RX_F_TRUNCATED)
            result.rx.append(RxSnap(
                meta=wire.meta_from_wire(snap.meta),
                tag_case=snap.tag_case, tag_seq=snap.tag_seq,
                tag_off=None if snap.tag_off == P.NO_TAG_OFF else snap.tag_off,
                rx_ns=snap.rx_ns, payload_len=snap.payload_len,
                payload_hash=snap.payload_hash,
                segs=[RxSeg(s.data_off, s.data_len, s.buf_len) for s in segs],
                payload=None if truncated else payload_bytes,
                queue=snap.queue, flags=snap.flags))
        return result
