"""A working connection to the ports of one link group.

The session owns one worker connection per port, hands out the shared tag
key, and runs cases in two modes:

- ``run_sync``: arm the receivers, send from one port, collect everything.
  One case at a time, exact attribution, used for probing and triage.
- ``run_batch``: many cases to the sender in one batch and one receive
  window per receiver. When a batch reports anomalies it is bisected, down
  to single cases run in sync mode, so a problem is always attributed to
  the case that caused it.

A worker that crashes, hangs or disappears raises :class:`WorkerFault`
carrying the case that was in flight.
"""

from __future__ import annotations

import dataclasses
import random
import secrets
import time
import types
from dataclasses import dataclass, field

from .. import proto as P
from ..model import Case, PortCaps, PortCfg
from .topology import LinkGroup, Port

_FAULT_EVENTS = {
    P.EventCode.WORKER_CRASH: "crash",
    P.EventCode.WORKER_HANG: "hang",
    P.EventCode.WORKER_EXIT: "lost",
    P.EventCode.DEV_REMOVED: "lost",
}

_CONNECTION_WORDS = ("timeout", "closed", "connection", "lost", "eof", "broken")


@dataclass
class Outcome:
    """One executed case: the sender's result and what each receiver saw."""

    case: Case
    tx: object = None                  # CaseResult of the sender
    rx: dict = field(default_factory=dict)     # port name -> CaseResult
    events: list = field(default_factory=list)
    duration_us: int = 0
    tx_port: str = ""
    notes: list = field(default_factory=list)
    # completion-entry layout per mock port, so that a checker which only
    # gets the outcome can decode injected entries
    forms: dict | None = None

    def results(self) -> dict:
        """Every result, keyed by port name."""
        out = dict(self.rx)
        if self.tx is not None:
            out[self.tx_port or getattr(self.tx, "worker", "") or "tx"] = self.tx
        return out


class WorkerFault(Exception):
    """A worker crashed, hung or went away while a case was in flight."""

    def __init__(self, port: str, kind: str, case_id: int, event=None, text: str = ""):
        super().__init__(f"{kind} on {port} during case {case_id}: {text}")
        self.port = port
        self.kind = kind            # "crash" | "hang" | "lost"
        self.case_id = case_id
        self.event = event
        self.text = text
        self.remaining: list = []   # cases of a batch that were not run


def _clone_result(res, **changes):
    """Copy of a result object with some attributes replaced."""
    try:
        return dataclasses.replace(res, **changes)
    except Exception:               # noqa: BLE001 - not a dataclass
        pass
    try:
        return res._replace(**changes)
    except Exception:               # noqa: BLE001 - not a namedtuple
        pass
    data = dict(vars(res))
    data.update(changes)
    return types.SimpleNamespace(**data)


def _open_request(pspec):
    req = getattr(pspec, "open", None)
    if req is not None:
        return req
    from pmdfuzz.agent.client import OpenRequest
    return OpenRequest(flags=getattr(pspec, "flags", 0),
                       watchdog_ms=getattr(pspec, "watchdog_ms", 30000),
                       lcore=getattr(pspec, "lcore", 0),
                       port_bdf=getattr(pspec, "bdf", ""),
                       build_id=getattr(pspec, "build", "rel"),
                       eal_extra=getattr(pspec, "eal_extra", ""))


_MOCK_ROLES = (P.Role.NONE, P.Role.TX, P.Role.INJECT)


def _mock_case(case: Case, full: int) -> Case:
    """A case as a mock worker takes it: its own role, or TX when it has none."""
    role = case.role if case.role in _MOCK_ROLES else P.Role.TX
    return case.for_role(role, extra_flags=full)


def _has_segmentation(case: Case) -> bool:
    from ..abi import Abi
    table = Abi().mbuf_tx
    seg_flags = table["TX_TCP_SEG"] | table["TX_UDP_SEG"]
    return any(pkt.meta.ol_flags & seg_flags for pkt in case.pkts)


class Session:
    """Worker connections for the ports of one link group."""

    def __init__(self, inventory, group: str, tag_key: int | None = None,
                 rx_window_us: int = 200_000, timeout: float = 10.0, capture: bool = True,
                 restart_wait: float = 5.0):
        self.inventory = inventory
        self.group_name = group
        self.tag_key = secrets.randbits(64) if tag_key is None else int(tag_key)
        self.rx_window_us = rx_window_us
        self.timeout = timeout
        self.capture = capture          # ask receivers for the payload bytes
        self.restart_wait = restart_wait  # how long to wait for a new worker
        self.rng = random.Random()
        self.ports: dict = {}
        self.group: LinkGroup | None = None
        self.events: list = []
        self._last_cfg: dict = {}
        self._cov: dict = {}
        self._faults: dict = {}          # consecutive faults per port
        self._faulted: dict = {}         # port -> fault kind since the last recovery
        self._supervisors: dict = {}
        self._forms: dict | None = None  # mock entry layouts, computed on first use

    # -- lifecycle ----------------------------------------------------------

    def open(self) -> None:
        """Connect a worker for every port of the group and say HELLO."""
        from pmdfuzz.agent.client import WorkerClient
        if self.group is not None and self.ports and all(
                getattr(p.client, "connected", False) for p in self.ports.values()):
            return                              # already open
        spec = self.inventory.groups[self.group_name]
        for name in spec.ports:
            pspec = self.inventory.port(name)
            host = self.inventory.host_of(name)
            client = WorkerClient(host.addr, getattr(host, "port", 5199),
                                  _open_request(pspec), label=name, timeout=self.timeout)
            ack = client.connect()
            if int(getattr(ack, "status", 0)) != 0:
                raise RuntimeError(f"cannot open a worker for {name}: "
                                   f"{getattr(ack, 'message', '')}")
            caps = client.hello(self.tag_key, True)
            self.ports[name] = Port(name, pspec, client, caps)
            self._cov_sync(name)
        self._forms = None                      # ports are known now
        self.group = LinkGroup(spec, list(self.ports.values()))

    def close(self) -> None:
        for port in self.ports.values():
            try:
                port.client.close()
            except Exception:           # noqa: BLE001 - closing must not raise
                pass
        for sup in self._supervisors.values():
            try:
                sup.close()
            except Exception:           # noqa: BLE001
                pass
        self._supervisors.clear()

    def caps_of(self) -> dict:
        return {name: port.caps for name, port in self.ports.items()}

    def _cov_sync(self, name: str) -> None:
        """Push the console's coverage bitmap to a worker (best effort)."""
        fn = getattr(self.ports[name].client, "cov_sync", None)
        if fn is None:
            return
        try:
            fn(self._cov.get(name, b""))
        except Exception:               # noqa: BLE001 - coverage sync is optional
            pass

    def sync_coverage(self, feedback) -> None:
        """Tell every worker which coverage ids the console already has."""
        for name in self.ports:
            self._cov[name] = feedback.coverage_for(name).to_bytes()
            self._cov_sync(name)

    def resync(self, name: str) -> None:
        """Re-do HELLO, the last configuration and COV_SYNC after a restart."""
        port = self.ports[name]
        try:
            # a batch may still be outstanding after a timeout
            port.client.collect_batch(1, 1.0)
        except Exception:                       # noqa: BLE001 - nothing in flight, fine
            pass
        port.caps = port.client.hello(self.tag_key, True)
        cfg = self._last_cfg.get(name)
        if cfg is not None:
            port.client.configure(cfg)
        self._cov_sync(name)

    def mock_forms(self) -> dict:
        """Completion-entry layout per mock port, from its open options."""
        if self._forms is None:
            try:
                from pmdfuzz.mock.cqe import form_from_eal_extra
            except ImportError:
                self._forms = {}
                return {}
            out = {}
            for name, port in self.ports.items():
                if not getattr(port, "mock", False):
                    continue
                req = getattr(port.spec, "open", None)
                extra = (getattr(req, "eal_extra", "") or "") if req is not None else ""
                if not extra:
                    extra = getattr(port.spec, "eal_extra", "") or ""
                try:
                    out[name] = form_from_eal_extra(extra)
                except Exception:                   # noqa: BLE001
                    pass
            self._forms = out
        return dict(self._forms)

    def note_healthy(self, name: str) -> None:
        """A case completed on this port: forget earlier faults."""
        self._faults[name] = 0

    def recover(self, name: str, wait: bool = True) -> str:
        """Bring a port back after a fault; escalates when faults repeat.

        First fault: wait for the supervisor to start a new worker (``wait``),
        then reconnect; if the session itself has ended, open a new one.
        Second consecutive fault: ask for a PCI function-level reset first.
        Third and later: ask for a driver rebind. Returns what was done; a
        port that cannot be brought back is reported, not raised.
        """
        self._faults[name] = self._faults.get(name, 0) + 1
        n = self._faults[name]
        done = "reconnect"
        port = self.ports[name]
        if n >= 2:
            level = P.RecoverLevel.FLR if n == 2 else P.RecoverLevel.REBIND
            sup = self._supervisor(name)
            if sup is not None:
                try:
                    status, level_done, message = sup.recover(port.caps.bdf, int(level))
                    done = f"{level.name.lower()} ({message.strip() or status})"
                except Exception as exc:        # noqa: BLE001
                    done = f"{level.name.lower()} failed: {exc}"
        if wait:
            self._wait_for_restart(port)
        if not getattr(port.client, "connected", True):
            # the supervisor ended the session (no automatic restart, or the
            # connection dropped): a new one has to be opened
            try:
                self._reopen(name)
            except Exception as exc:            # noqa: BLE001
                done += f"; reopen failed: {type(exc).__name__}: {exc}"
            return done
        last = None
        for _ in range(3):
            try:
                self.resync(name)
                last = None
                break
            except Exception as exc:            # noqa: BLE001
                last = exc
                time.sleep(0.2)
        if last is not None:
            # not `exc`: Python unbinds it when the except block ends
            done += f"; reconnect failed: {type(last).__name__}: {last}"
        return done

    def _reopen(self, name: str) -> None:
        """Open a fresh worker session for a port whose session has ended.

        The port object stays (the link group and any caller hold it); only
        its client is replaced.
        """
        from pmdfuzz.agent.client import WorkerClient
        port = self.ports[name]
        try:
            port.client.close()
        except Exception:                       # noqa: BLE001
            pass
        host = self.inventory.host_of(name)
        client = WorkerClient(host.addr, getattr(host, "port", 5199),
                              _open_request(port.spec), label=name, timeout=self.timeout)
        client.connect()
        port.client = client
        self.resync(name)

    def _wait_for_restart(self, port: Port) -> None:
        """Wait until the supervisor reports a new worker, or the session ends."""
        client = port.client
        epoch = getattr(client, "epoch", None)
        deadline = time.monotonic() + self.restart_wait
        while time.monotonic() < deadline:
            events = self._drain(port)
            self.events.extend(events)
            if any(int(getattr(ev, "code", 0)) == int(P.EventCode.WORKER_RESTARTED)
                   for ev in events):
                return
            if epoch is not None and getattr(client, "epoch", None) != epoch:
                return
            if not getattr(client, "connected", True):
                return
            time.sleep(0.05)

    def recover_all(self) -> list:
        """Recover every port that has a fault waiting; returns what was done.

        A fault on one port often takes its neighbours with it (a receiver
        that was armed for the same case dies too), and their events are
        still buffered in their clients. This looks at every port, so that
        no stale fault is mistaken for a new one later.
        """
        done = []
        handled = set()
        for _round in range(3):
            names = {name: kind for name, kind in self._faulted.items()
                     if name not in handled}
            restarted = set()
            for name, port in self.ports.items():
                if name in handled:
                    continue
                before = getattr(port.client, "epoch", None)
                events = self._drain(port)
                self.events.extend(events)
                if any(int(getattr(ev, "code", 0)) == int(P.EventCode.WORKER_RESTARTED)
                       for ev in events) or (
                           before is not None
                           and getattr(port.client, "epoch", None) != before):
                    restarted.add(name)
                fault = self._fault_from_events(port, events, [])
                if fault is not None:
                    names[name] = fault.kind
                elif not getattr(port.client, "connected", True):
                    names.setdefault(name, "lost")
            if not names:
                break
            for name in self.ports:
                if name in names:
                    wait = names[name] != "lost" and name not in restarted
                    done.append(f"{name}: {self.recover(name, wait=wait)}")
                    handled.add(name)
            time.sleep(0.1)     # a neighbour that died with it may not have reported yet
        self._faulted = {name: kind for name, kind in self._faulted.items()
                         if name not in handled}
        return done

    def _supervisor(self, name: str):
        """A host-level connection for recovery requests, or None."""
        host = self.inventory.host_of(name)
        key = getattr(host, "name", None) or host.addr
        if key in self._supervisors:
            return self._supervisors[key]
        try:
            from pmdfuzz.agent.client import SupervisorClient
            sup = SupervisorClient(host.addr, getattr(host, "port", 5199),
                                   timeout=self.timeout)
            sup.connect()
        except Exception:                       # noqa: BLE001
            sup = None
        self._supervisors[key] = sup
        return sup

    # -- running cases ------------------------------------------------------

    def _roles(self, tx, rx):
        if tx is not None and rx is not None:
            return tx, list(rx)
        if self.group is None:
            raise RuntimeError("the session is not open")
        return self.group.choose(self.rng)

    def _drain(self, port: Port) -> list:
        """Events the client has buffered that no collect call returned."""
        client = port.client
        drain = getattr(client, "drain_events", None)
        if drain is not None:
            try:
                return list(drain())
            except Exception:                   # noqa: BLE001
                return []
        events = getattr(client, "events", None)
        if not events:
            return []
        out = list(events)
        try:
            events.clear()
        except AttributeError:
            pass
        return out

    def _fault_from_events(self, port: Port, events, inflight):
        for ev in events:
            try:
                code = P.EventCode(int(getattr(ev, "code", 0)))
            except ValueError:
                continue
            kind = _FAULT_EVENTS.get(code)
            if kind is None:
                continue
            case_id = int(getattr(ev, "case_id", 0) or 0) or (inflight[0] if inflight else 0)
            self._faulted[port.name] = kind
            return WorkerFault(port.name, kind, case_id, ev, getattr(ev, "text", "") or "")
        return None

    def _fault_from_exc(self, port: Port, exc: BaseException, inflight):
        """A WorkerFault for a lost connection or timeout; None for anything else."""
        name = type(exc).__name__.lower()
        lost = isinstance(exc, (OSError, EOFError, TimeoutError, ConnectionError)) or \
            any(word in name for word in _CONNECTION_WORDS)
        if not lost:
            try:
                from pmdfuzz.agent.client import AgentDisconnected, AgentTimeout
            except ImportError:
                pass
            else:
                lost = isinstance(exc, (AgentDisconnected, AgentTimeout))
        if lost:
            self._faulted[port.name] = "lost"
            return WorkerFault(port.name, "lost", inflight[0] if inflight else 0, None,
                               f"{type(exc).__name__}: {exc}")
        return None

    def _fault(self, port: Port, exc: BaseException, inflight: list) -> WorkerFault:
        """The fault behind a failed send or collect: events first, then the exception."""
        events = self._drain(port)
        self.events.extend(events)
        fault = self._fault_from_events(port, events, inflight)
        if fault is None:
            fault = self._fault_from_exc(port, exc, inflight)
        if fault is None:
            raise exc
        return fault

    def _collect(self, port: Port, n: int, inflight: list):
        try:
            outcome = port.client.collect_batch(n, self.timeout)
        except Exception as exc:                # noqa: BLE001
            raise self._fault(port, exc, inflight) from exc
        events = list(getattr(outcome, "events", None) or ()) + self._drain(port)
        self.events.extend(events)
        fault = self._fault_from_events(port, events, inflight)
        if fault is not None:
            raise fault
        results = list(getattr(outcome, "results", None) or ())
        if len(results) < n:
            self._faulted[port.name] = "lost"
            raise WorkerFault(port.name, "lost", inflight[0] if inflight else 0, None,
                              f"expected {n} result(s), got {len(results)}")
        return results

    def _send(self, port: Port, cases: list, inflight: list) -> None:
        try:
            port.client.send_batch(cases)
        except Exception as exc:                # noqa: BLE001
            raise self._fault(port, exc, inflight) from exc

    def run_sync(self, case: Case, tx: Port | None = None, rx=None) -> Outcome:
        """Run one case: arm the receivers, send, collect.

        ``tx`` / ``rx`` choose the sender and the receivers; by default the
        group's mode decides. A single port sending to itself is run in the
        worker's TX_RX role, and its result carries both directions.
        """
        tx, rx = self._roles(tx, rx)
        start = time.monotonic_ns()
        inflight = [case.case_id]
        window = case.timeout_us or self.rx_window_us
        expect = 0 if _has_segmentation(case) else case.n_copies
        out = Outcome(case=case, tx_port=tx.name)
        for port in [tx] + list(rx):
            self._last_cfg[port.name] = case.cfg
        full = P.CASE_F_CAPTURE_FULL if self.capture else 0
        if tx.mock:
            # no wire: the worker runs the case as it is (TX, INJECT or ops only)
            self._send(tx, [_mock_case(case, full)], inflight)
            out.tx = self._collect(tx, 1, inflight)[0]
            out.notes.append("mock port: no receivers")
        elif len(rx) == 1 and rx[0] is tx:
            tx_case = case.for_role(P.Role.TX_RX, extra_flags=full)
            self._send(tx, [tx_case], inflight)
            out.tx = self._collect(tx, 1, inflight)[0]
        else:
            rx_case = dataclasses.replace(
                case.for_role(P.Role.RX, expect_pkts=expect, timeout_us=window,
                              extra_flags=full), ops=())
            for port in rx:
                self._send(port, [rx_case], inflight)
            self._send(tx, [case.for_role(P.Role.TX, extra_flags=full)], inflight)
            out.tx = self._collect(tx, 1, inflight)[0]
            for port in rx:
                out.rx[port.name] = self._collect(port, 1, inflight)[0]
        out.duration_us = (time.monotonic_ns() - start) // 1000
        out.forms = self.mock_forms() or None
        for port in [tx] + list(rx):
            self.note_healthy(port.name)
        return out

    def _slice(self, result, case_id: int):
        """The part of a receive window that belongs to one case.

        Frames without a tag are attributed to the case of the tagged frame
        before them, which is how the later segments of a TSO burst arrive.
        """
        snaps = list(getattr(result, "rx", None) or ())
        mine = []
        current = None
        for snap in snaps:
            tag = getattr(snap, "tag_case", 0) or 0
            if tag:
                current = tag
            if current == case_id:
                mine.append(snap)
        return _clone_result(result, rx=mine, rx_count=len(mine))

    @staticmethod
    def _suspicious(outcome: Outcome) -> bool:
        for result in outcome.results().values():
            if result is None:
                continue
            if getattr(result, "anomalies", None):
                return True
            if int(getattr(result, "status", 0)) != int(P.Status.OK):
                return True
        return False

    def run_batch(self, cases: list, tx: Port | None = None, rx=None) -> list:
        """Run several cases at once, bisecting when the batch reports anomalies.

        Cases with different port configurations are run as separate batches,
        because a receiver can hold only one configuration per window.
        """
        if not cases:
            return []
        chunks: list = []
        for case in cases:
            if chunks and chunks[-1][0].cfg == case.cfg:
                chunks[-1].append(case)
            else:
                chunks.append([case])
        out: list = []
        for chunk in chunks:
            out.extend(self._run_chunk(chunk, tx, rx))
        return out

    def _run_chunk(self, cases: list, tx, rx) -> list:
        if len(cases) == 1:
            return [self.run_sync(cases[0], tx, rx)]
        tx, rx = self._roles(tx, rx)
        ids = [c.case_id for c in cases]
        start = time.monotonic_ns()
        for port in [tx] + list(rx):
            self._last_cfg[port.name] = cases[0].cfg
        full = P.CASE_F_CAPTURE_FULL if self.capture else 0
        if tx.mock:
            try:
                self._send(tx, [_mock_case(c, full) for c in cases], ids)
                results = self._collect(tx, len(cases), ids)
            except WorkerFault as fault:
                fault.remaining = list(cases)
                raise
            duration = (time.monotonic_ns() - start) // 1000
            outcomes = [Outcome(case=c, tx=r, tx_port=tx.name, duration_us=duration,
                                notes=["mock port: no receivers"])
                        for c, r in zip(cases, results)]
        elif len(rx) == 1 and rx[0] is tx:
            try:
                tx_cases = [c.for_role(P.Role.TX_RX, extra_flags=full) for c in cases]
                self._send(tx, tx_cases, ids)
                results = self._collect(tx, len(cases), ids)
            except WorkerFault as fault:
                fault.remaining = list(cases)
                raise
            duration = (time.monotonic_ns() - start) // 1000
            outcomes = [Outcome(case=c, tx=r, tx_port=tx.name, duration_us=duration)
                        for c, r in zip(cases, results)]
        else:
            window = self.rx_window_us + 20_000 * len(cases)
            rx_case = dataclasses.replace(
                cases[0].for_role(P.Role.RX, expect_pkts=0, timeout_us=window,
                                  tag_range=(min(ids), max(ids)), extra_flags=full), ops=())
            try:
                for port in rx:
                    self._send(port, [rx_case], ids)
                self._send(tx, [c.for_role(P.Role.TX, extra_flags=full) for c in cases], ids)
                tx_results = self._collect(tx, len(cases), ids)
                rx_results = {port.name: self._collect(port, 1, ids)[0] for port in rx}
            except WorkerFault as fault:
                fault.remaining = list(cases)
                raise
            duration = (time.monotonic_ns() - start) // 1000
            outcomes = []
            for case, result in zip(cases, tx_results):
                out = Outcome(case=case, tx=result, tx_port=tx.name, duration_us=duration)
                for name, res in rx_results.items():
                    out.rx[name] = self._slice(res, case.case_id)
                outcomes.append(out)
        for port in [tx] + list(rx):
            self.note_healthy(port.name)
        forms = self.mock_forms() or None
        for o in outcomes:
            o.forms = forms
        bad = [i for i, o in enumerate(outcomes) if self._suspicious(o)]
        if not bad:
            return outcomes
        if len(bad) * 2 <= len(outcomes):
            # few suspects: rerun each one alone for exact attribution
            for i in bad:
                try:
                    outcomes[i] = self.run_sync(outcomes[i].case, tx, rx)
                except WorkerFault as fault:
                    fault.remaining = list(cases)
                    raise
                if not self._suspicious(outcomes[i]):
                    outcomes[i].notes.append("anomaly seen in the batch, not alone")
            return outcomes
        mid = len(outcomes) // 2
        return self._run_chunk(cases[:mid], tx, rx) + self._run_chunk(cases[mid:], tx, rx)
