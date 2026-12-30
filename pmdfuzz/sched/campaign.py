"""The fuzzing loop.

Pick a seed, mutate it, run it, look at what came back, keep what is new.
Three kinds of news drive the loop: coverage ids the console has not seen,
anomaly signatures it has not seen, and RX mbuf shapes it has not seen. A
finding (an anomaly or a sender/receiver difference) is confirmed by
replaying the case, shrunk, and stored as a bundle. A worker that crashes or
hangs is recovered, the case in flight is recorded and replayed, and the loop
goes on.
"""

from __future__ import annotations

import glob
import os
import platform
import random
import time
from dataclasses import dataclass, replace

from .. import proto as P
from ..abi import Abi
from ..feedback import Feedback
from ..model import (Case, MbufMeta, Pkt, PortCfg, Seg, Truth, TxSpec,
                     next_case_id)
from ..model import serialize
from ..oracle import crash_finding
from ..triage.analyze import analyze_outcome
from .config import STRATEGY_WEIGHTS, CampaignConfig
from .session import Session, WorkerFault

_SEED_EXTENSIONS = (".json", ".yaml", ".yml")


@dataclass
class RunSummary:
    """What a campaign run did."""

    run_id: int = 0
    cases: int = 0
    findings: int = 0            # distinct problems (warn or worse)
    repeats: int = 0             # findings whose signature was already known
    crashes: int = 0
    hangs: int = 0
    lost: int = 0                # workers that went away without a crash report
    duration_s: float = 0.0
    edges: int = 0
    corpus: int = 0
    stop_reason: str = ""

    def describe(self) -> str:
        rate = self.cases / self.duration_s if self.duration_s > 0 else 0.0
        return (f"{self.cases} case(s) in {self.duration_s:.1f}s ({rate:.1f}/s), "
                f"{self.findings} finding(s), {self.repeats} repeat(s), "
                f"{self.crashes} crash(es), {self.hangs} hang(s), {self.lost} lost, "
                f"{self.edges} edge(s), corpus {self.corpus}, "
                f"stopped: {self.stop_reason or 'running'}")


def _default_seeds(caps=None) -> list:
    """A handful of plain and checksum-offloaded packets.

    Used only when no seeds are configured and the generator package is not
    available, so that a campaign can still start.
    """
    from ..oracle import wire as W
    abi = caps.abi if caps is not None else Abi()
    eth = bytes.fromhex("020000000001020000000002") + b"\x08\x00"
    src, dst = b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02"

    def ipv4(proto: int, payload_len: int) -> bytes:
        h = bytes((0x45, 0)) + (20 + payload_len).to_bytes(2, "big") + \
            b"\x00\x01\x40\x00\x40" + bytes((proto,)) + b"\x00\x00" + src + dst
        return h[:10] + W.ipv4_checksum(h).to_bytes(2, "big") + h[12:]

    def tcp(payload: bytes) -> bytes:
        return (1234).to_bytes(2, "big") + (80).to_bytes(2, "big") + \
            (1000).to_bytes(4, "big") + b"\x00" * 4 + b"\x50\x18" + \
            b"\xff\xff\x00\x00\x00\x00" + payload

    def udp(payload: bytes) -> bytes:
        return (1234).to_bytes(2, "big") + (53).to_bytes(2, "big") + \
            (8 + len(payload)).to_bytes(2, "big") + b"\x00\x00" + payload

    seeds = []
    for name, proto, l4_len, build in (("tcp", 6, 20, tcp), ("udp", 17, 8, udp)):
        l4 = build(b"A" * 64)
        data = eth + ipv4(proto, len(l4)) + l4
        payload_off = 14 + 20 + l4_len
        truth = Truth(l2_len=14, l3_len=20, l4_len=l4_len, eth_type=0x0800,
                      ip_proto=proto, payload_off=payload_off)
        meta = MbufMeta(l2_len=14, l3_len=20, l4_len=l4_len)
        plain = Pkt(segs=(Seg(data),), meta=meta, tag_off=payload_off, truth=truth)
        seeds.append(Case(case_id=next_case_id(), pkts=(plain,), name=f"{name}-plain"))
        off_meta = meta.with_(ol_flags=abi.mask(
            "mbuf_tx", ["TX_IPV4", "TX_IP_CKSUM", f"TX_{name.upper()}_CKSUM"]))
        cfg = PortCfg(tx_offloads=abi.mask(
            "tx_offload", ["IPV4_CKSUM", f"{name.upper()}_CKSUM"]))
        seeds.append(Case(case_id=next_case_id(), cfg=cfg,
                          pkts=(plain.with_(meta=off_meta),),
                          name=f"{name}-checksum-offload"))
    return seeds


class Campaign:
    """Runs cases until a stop condition is met.

    ``engine`` is a ``pmdfuzz.mut.MutationEngine`` (or anything with
    ``mutate(case, caps=None)``); without one the seeds are run as they are.
    ``feedback`` defaults to a fresh :class:`pmdfuzz.feedback.Feedback`.
    ``store``, ``corpus`` and ``crashes`` are the ``pmdfuzz.store`` objects
    and are all optional. ``triage`` defaults to :mod:`pmdfuzz.triage`.
    """

    def __init__(self, config: CampaignConfig, session: Session, engine=None,
                 feedback=None, store=None, corpus=None, triage=None, crashes=None,
                 clock=time.monotonic, log=print):
        self.config = config
        self.session = session
        self.engine = engine
        self.feedback = feedback if feedback is not None else Feedback(
            weights=STRATEGY_WEIGHTS.get(config.strategy))
        self.store = store
        self.corpus = corpus
        self.triage = triage
        self.crashes = crashes
        self.clock = clock
        self.log = log if log is not None else (lambda *a, **k: None)
        self.summary = RunSummary()
        self.rng = random.Random(config.seed)
        self._stop = False
        self._seen: set = set()
        self._inflight: dict = {}
        self._last_case: Case | None = None
        self._last_progress = 0.0
        self._start = 0.0
        self._consecutive_faults = 0

    def stop(self) -> None:
        """Ask the loop to finish after the case in flight."""
        self._stop = True

    # -- the loop -----------------------------------------------------------

    def run(self) -> RunSummary:
        problems = self.config.validate()
        if problems:
            raise ValueError("bad campaign configuration: " + "; ".join(problems))
        self._start = self.clock()
        self._last_progress = self._start
        self.summary = RunSummary()
        if self.store is not None:
            try:
                self.summary.run_id = self.store.start_run(self.config.name,
                                                           self.config.to_dict())
            except Exception as exc:            # noqa: BLE001
                self.log(f"store: cannot start a run: {exc}")
        opened = False
        try:
            try:
                self.session.open()
            except Exception as exc:            # noqa: BLE001
                self.log(f"cannot open the session: {exc}")
                self.summary.stop_reason = "session unavailable"
                return self.summary
            opened = True
            self.session.sync_coverage(self.feedback)
            # the seeds depend on the ports (what a mock port accepts, which
            # entry layout it uses), so they are loaded once the session is open
            seeds = self._load_seeds()
            for seed in seeds:
                self.feedback.selector.add(seed, 1.0)
            self.log(f"campaign {self.config.name!r}: {len(seeds)} seed(s), "
                     f"mode {self.config.mode}, strategy {self.config.strategy}")
            while True:
                reason = self._stop_reason()
                if reason:
                    self.summary.stop_reason = reason
                    break
                if self.config.mode == "batch" and self.config.batch_size > 1:
                    if not self._run_batch():
                        self.summary.stop_reason = "no seeds"
                        break
                elif not self._run_single():
                    self.summary.stop_reason = "no seeds"
                    break
                self._progress()
        finally:
            if opened:
                self.session.close()
            self.summary.duration_s = self.clock() - self._start
            self.summary.edges = self.feedback.total_edges()
            self.summary.corpus = len(self.feedback.selector)
            if self.store is not None:
                try:
                    self.store.finish_run(self.summary.run_id, self.summary.__dict__.copy())
                except Exception as exc:        # noqa: BLE001
                    self.log(f"store: cannot finish the run: {exc}")
        return self.summary

    def _stop_reason(self) -> str:
        if self._stop:
            return "stopped"
        cfg = self.config
        if cfg.duration_s > 0 and self.clock() - self._start >= cfg.duration_s:
            return "duration"
        if cfg.max_cases and self.summary.cases >= cfg.max_cases:
            return "max cases"
        if cfg.max_findings and self.summary.findings >= cfg.max_findings:
            return "max findings"
        if self._consecutive_faults >= cfg.max_consecutive_faults:
            # a case that faults is not a completed case: without this the
            # loop would never reach a case limit
            return "too many faults"
        return ""

    def _progress(self) -> None:
        now = self.clock()
        every = max(1, self.config.progress_every)
        if self.summary.cases % every and now - self._last_progress < 10.0:
            return
        self._last_progress = now
        s = self.summary
        elapsed = max(now - self._start, 1e-6)
        self.log(f"[{elapsed:7.1f}s] cases {s.cases} ({s.cases / elapsed:.1f}/s) "
                 f"findings {s.findings} crashes {s.crashes} hangs {s.hangs} "
                 f"edges {self.feedback.total_edges()} corpus {len(self.feedback.selector)}")

    # -- seeds and cases ----------------------------------------------------

    def _any_caps(self):
        for port in self.session.ports.values():
            return port.caps
        return None

    def _load_seeds(self) -> list:
        cases: list = []
        for path in self.config.seeds:
            files = [path]
            if os.path.isdir(path):
                files = sorted(f for f in glob.glob(os.path.join(path, "*"))
                               if f.endswith(_SEED_EXTENSIONS))
            for name in files:
                try:
                    cases.append(serialize.load(name))
                except Exception as exc:        # noqa: BLE001
                    self.log(f"seed {name}: {exc}")
        if not cases and self.corpus is not None:
            try:
                cases = list(self.corpus.load_all())
            except Exception as exc:            # noqa: BLE001
                self.log(f"corpus: {exc}")
        if not cases:
            cases = self._generated_seeds()
        # fresh ids: tags must not collide with those of an earlier run; the
        # id the seed was stored under is kept in its provenance
        out = []
        for case in cases:
            provenance = dict(case.provenance)
            provenance.setdefault("seed_id", case.case_id)
            out.append(replace(case, case_id=next_case_id(), provenance=provenance))
        out += self._inject_seeds()
        return out

    def _generated_seeds(self) -> list:
        """The generator's seed corpus: every template the PMD supports.

        Falls back to a handful of plain packets when the generator package
        is not available or cannot build a corpus for this port.
        """
        caps = self._any_caps()
        try:
            from ..gen.seeds import build_seed_corpus
        except ImportError:
            return _default_seeds(caps)
        try:
            cases = list(build_seed_corpus(caps, seed=self.config.seed))
        except Exception as exc:            # noqa: BLE001
            self.log(f"seed corpus: {exc}; using plain packets instead")
            return _default_seeds(caps)
        return cases or _default_seeds(caps)

    def _inject_seeds(self) -> list:
        """Seeds for the receive path of a mock port: it has no wire to receive on."""
        forms = self.session.mock_forms() if hasattr(self.session, "mock_forms") else {}
        if not forms:
            return []
        try:
            from ..mock.cases import inject_seeds
        except ImportError:
            return []
        out = []
        for form in sorted(set(forms.values())):
            try:
                out += inject_seeds(form, self._any_caps(), seed=self.config.seed)
            except Exception as exc:            # noqa: BLE001
                self.log(f"no INJECT seeds for the {form} layout: {exc}")
        return out

    def _mock_form(self):
        """The completion-entry layout of the group's mock port, if any."""
        forms = self.session.mock_forms() if hasattr(self.session, "mock_forms") else {}
        return next(iter(forms.values()), None)

    def _make_case(self, seed: Case) -> Case:
        caps = self._any_caps()
        case = seed
        if self.engine is not None:
            try:
                case = self.engine.mutate(seed, caps=caps, form=self._mock_form())
            except TypeError:
                try:
                    case = self.engine.mutate(seed, caps=caps)
                except TypeError:
                    case = self.engine.mutate(seed)
        case = replace(case, case_id=next_case_id())
        self._last_case = case
        return case

    def _run_single(self) -> bool:
        seed = self.feedback.selector.pick(self.rng)
        if seed is None:
            return False
        case = self._make_case(seed)
        self._inflight[case.case_id] = case
        try:
            outcome = self.session.run_sync(case)
        except WorkerFault as fault:
            self._handle_fault(fault)
            return True
        finally:
            self._inflight.pop(case.case_id, None)
        self._observe(outcome)
        return True

    def _run_batch(self) -> bool:
        cases = []
        for _ in range(self.config.batch_size):
            if self._stop_reason():
                break
            seed = self.feedback.selector.pick(self.rng)
            if seed is None:
                break
            cases.append(self._make_case(seed))
        if not cases:
            return False
        for case in cases:
            self._inflight[case.case_id] = case
        try:
            outcomes = self.session.run_batch(cases)
        except WorkerFault as fault:
            self._handle_fault(fault)
            rest = [c for c in getattr(fault, "remaining", []) if c.case_id != fault.case_id]
            outcomes = []
            if rest and not self._stop_reason():
                try:
                    outcomes = self.session.run_batch(rest)
                except WorkerFault as again:
                    self._handle_fault(again)
        finally:
            for case in cases:
                self._inflight.pop(case.case_id, None)
        for outcome in outcomes:
            self._observe(outcome)
        return True

    # -- looking at results -------------------------------------------------

    def _observe(self, outcome) -> None:
        self.summary.cases += 1
        self._consecutive_faults = 0
        caps = self.session.caps_of()
        observation = self.feedback.observe(outcome)
        forms = self.session.mock_forms() if hasattr(self.session, "mock_forms") else None
        findings = analyze_outcome(outcome, caps, forms=forms)
        if self.store is not None:
            try:
                self.store.add_case(self.summary.run_id, outcome.case, "campaign")
                for result in outcome.results().values():
                    if result is None:
                        continue
                    self.store.add_result(self.summary.run_id, result)
                    # the worker reports only the ids that were new to it, so
                    # every id of a run is recorded once, plus its repeat hits
                    ids = list(getattr(result, "cov", None) or ())
                    if ids:
                        self.store.add_coverage(self.summary.run_id, ids)
            except Exception as exc:            # noqa: BLE001
                self.log(f"store: {exc}")
        fresh = []
        for finding in findings:
            key = f"{finding.worker}|{finding.signature}"
            if key in self._seen:
                self.summary.repeats += 1
            else:
                self._seen.add(key)
                if finding.is_problem:
                    fresh.append(finding)
            if self.store is not None:
                try:
                    self.store.add_finding(self.summary.run_id, finding)
                except Exception as exc:        # noqa: BLE001
                    self.log(f"store: {exc}")
        if fresh:
            self.summary.findings += len(fresh)
            for finding in fresh:
                self.log(f"[{finding.severity}] {finding.kind} on {finding.worker}: "
                         f"{finding.detail[:200]}")
            self._triage(outcome.case, fresh[0])
            if self.config.stop_on_finding:
                self._stop = True
        if observation.interesting:
            reason = (f"cov+{observation.new_cov_count} anom+{len(observation.new_anomalies)} "
                      f"shape+{observation.new_shapes}")
            if self.corpus is not None:
                try:
                    self.corpus.add(outcome.case, reason)
                except Exception as exc:        # noqa: BLE001
                    self.log(f"corpus: {exc}")
            self.feedback.selector.add(outcome.case, observation.novelty)

    def _triage_module(self):
        if self.triage is not None:
            return self.triage
        try:
            import pmdfuzz.triage as module
        except ImportError:
            return None
        return module

    def _env(self) -> dict:
        return {"python": platform.python_version(), "platform": platform.platform(),
                "tag_key": f"{self.session.tag_key:#018x}"}

    def _triage(self, case: Case, finding) -> None:
        """Confirm a finding by replay, shrink it, and store a bundle."""
        triage = self._triage_module()
        if triage is None or finding.kind in ("crash", "hang", "lost"):
            return
        caps = self.session.caps_of()
        try:
            confirmed = triage.confirm(self.session, case, n=2, kinds={finding.kind},
                                       caps=caps)
        except WorkerFault as fault:
            self.log(f"replay of case {case.case_id} faulted: {fault}")
            self.session.recover(fault.port)
            return
        except Exception as exc:                # noqa: BLE001
            self.log(f"replay of case {case.case_id} failed: {exc}")
            return
        if not confirmed:
            self.log(f"{finding.kind} on {finding.worker} did not reproduce on replay")
            return
        self._bundle(finding.kind, case, finding)

    def _bundle(self, kind: str, case: Case, finding) -> None:
        triage = self._triage_module()
        caps = self.session.caps_of()
        small = case
        if triage is not None and self.config.minimize:
            try:
                small = triage.minimize(self.session, case, n=2, kinds={finding.kind},
                                        caps=caps)
            except WorkerFault as fault:
                self.log(f"minimizing case {case.case_id} faulted: {fault}")
                self.session.recover(fault.port)
            except Exception as exc:            # noqa: BLE001
                self.log(f"minimizing case {case.case_id} failed: {exc}")
        env = self._env()
        meta = {"finding": finding.to_dict()}
        if triage is not None:
            try:
                _case, extra = triage.make_bundle(kind, small, self.session, env,
                                                  finding.detail)
                meta.update(extra)
            except Exception as exc:            # noqa: BLE001
                meta["bundle_error"] = str(exc)
        if self.crashes is not None:
            try:
                bundle = self.crashes.add(kind, small, env, finding.detail, meta)
                self.log(f"bundle for {kind} on {finding.worker}: {bundle}")
            except Exception as exc:            # noqa: BLE001
                self.log(f"cannot store the bundle: {exc}")

    def _handle_fault(self, fault: WorkerFault) -> None:
        """A worker died or went away: record the case in flight and recover."""
        kind = fault.kind
        self._consecutive_faults += 1
        if kind == "crash":
            self.summary.crashes += 1
        elif kind == "hang":
            self.summary.hangs += 1
        else:
            self.summary.lost += 1
        case = self._inflight.get(fault.case_id) or self._last_case
        actions = self.session.recover_all()
        self.log(f"[{kind}] {fault.port}, case {fault.case_id}: {fault.text[:300]} -> "
                 + ("; ".join(actions) if actions else "nothing to recover"))
        if case is None:
            return
        finding = crash_finding(kind, case, fault.port, fault.text)
        key = f"{finding.worker}|{finding.signature}"
        if key in self._seen:
            self.summary.repeats += 1
            return
        self._seen.add(key)
        self.summary.findings += 1
        if self.store is not None:
            try:
                self.store.add_case(self.summary.run_id, case, "fault")
                self.store.add_finding(self.summary.run_id, finding)
            except Exception as exc:            # noqa: BLE001
                self.log(f"store: {exc}")
        if kind == "lost" or not self.config.replay_on_fault:
            return
        triage = self._triage_module()
        if triage is None:
            return
        confirmed = False
        try:
            confirmed = triage.confirm(self.session, case, n=2, kinds={kind},
                                       caps=self.session.caps_of())
        except WorkerFault as again:
            confirmed = True                    # it died again on replay
            self.session.recover(again.port)
        except Exception as exc:                # noqa: BLE001
            self.log(f"replay of case {case.case_id} failed: {exc}")
            return
        if confirmed:
            self._bundle(kind, case, finding)
        else:
            self.log(f"{kind} on {fault.port} did not reproduce on replay")
