# Module interfaces

Contracts between the pieces of PMDFuzz. Whoever implements a module may add
private helpers freely but must keep the names, signatures and return types
below, because the other modules are written against them in parallel.

## Ground rules

- Python: standard library only. `yaml` and `scapy` are optional and imported
  inside the function that needs them. Target Python 3.9+, use
  `from __future__ import annotations`.
- Python modules may import `pmdfuzz.proto`, `pmdfuzz.wire`, `pmdfuzz.abi`,
  `pmdfuzz.model` (the foundation) and the other packages only where this
  document says so.
- Every subpackage's `cli.py` exposes `main(command: str, argv: list[str]) -> int`
  and builds its own `argparse.ArgumentParser(prog="pmdfuzz <command>")`.
- Tests live in `tests/py/test_<package>_*.py` (pytest).
- C: C11, Linux, no warnings under `-Wall -Wextra`. The agent never calls a
  DPDK function it has not seen in the 24.11 headers; check with
  `python scripts/devcheck.py syntax [files]`.
- The wire protocol is `proto/fuzzproto.h`; C code uses
  `agent/include/fz_frame.h` (frames), `agent/include/fz_case.h` (cases,
  results, tags) and `agent/include/fz_shm.h` (supervisor/worker shared page).
  Do not change the protocol without changing `pmdfuzz/proto.py` and
  `pmdfuzz/wire.py` in the same commit and re-running `devcheck.py proto`.

## Data that crosses module boundaries

```python
# pmdfuzz.model (foundation, already implemented)
Case(case_id, cfg: PortCfg, pkts: tuple[Pkt, ...], ops: tuple[Op, ...], hw: tuple[HwDesc, ...],
     role, tx: TxSpec, flags, timeout_us, expect_pkts, tag_lo, tag_hi, hw_flags, name, provenance)
Pkt(segs: tuple[Seg, ...], meta: MbufMeta, topology, repeat, tag_off, clone_count, flags, truth: Truth|None)
Seg(payload: bytes, kind, data_off, buf_len, data_len)        # None override = builder derives it
MbufMeta(ol_flags, l2_len, l3_len, l4_len, tso_segsz, outer_l2_len, outer_l3_len, vlan_tci, vlan_tci_outer,
         packet_type, rss, fdir_lo, fdir_hi, timestamp, userdata, userdata2,
         pkt_len, data_len, nb_segs, refcnt, port, priv_size, data_off, buf_len, dynfields)
PortCaps(...)            # from HELLO_ACK; has .abi, .flag_table, .xstats, capability masks
```

`Case.for_role(role, expect_pkts, timeout_us, extra_flags, tag_range)` derives the
per-worker variant. Roles: `proto.Role.{NONE,TX,RX,TX_RX,ECHO,INJECT}`.

## pmdfuzz.agent  (console <-> agent)

```python
# client.py
@dataclass
class OpenRequest:
    flags: int = 0; watchdog_ms: int = 30000; lcore: int = 0
    mempool_mbufs: int = 0; mempool_cache: int = 0; data_room_size: int = 0; priv_size: int = 0
    port_bdf: str = ""; build_id: str = "rel"; eal_extra: str = ""

@dataclass
class Anomaly: code: int; severity: int; text: str
@dataclass
class OpResult: opcode: int; status: int; data: bytes
@dataclass
class RxSeg: data_off: int; data_len: int; buf_len: int
@dataclass
class RxSnap:
    meta: MbufMeta; tag_case: int; tag_seq: int; tag_off: int | None; rx_ns: int
    payload_len: int; payload_hash: int; segs: list[RxSeg]; payload: bytes | None; queue: int; flags: int
@dataclass
class CaseResult:
    case_id: int; status: int; flags: int; elapsed_us: int
    tx_sent: int; tx_not_sent: int; tx_freed: int; rx_count: int
    ops: list[OpResult]; anomalies: list[Anomaly]; xstats: list[tuple[str, int]]; cov: list[int]
    rx: list[RxSnap]; worker: str
@dataclass
class Event: code: int; epoch: int; case_id: int; text: str; worker: str
@dataclass
class BatchOutcome: results: list[CaseResult]; done: bool; events: list[Event]

class SupervisorClient:
    def __init__(self, addr: str, port: int = 5199, timeout: float = 10.0)
    def connect(self) -> None
    def close(self) -> None
    def host_info(self) -> pmdfuzz.model.HostInfo
    def list_pci(self) -> list[pmdfuzz.model.PciDevice]
    def recover(self, bdf: str, level: int, session_id: int = 0) -> tuple[int, int, str]
    def bye(self) -> None
    def drain_events(self) -> list[Event]

class WorkerClient:
    def __init__(self, addr: str, port: int, req: OpenRequest, label: str = "", timeout: float = 10.0)
    def connect(self) -> proto.OpenAckWire
    def hello(self, tag_key: int, want_cov: bool = True) -> pmdfuzz.model.PortCaps
    def configure(self, cfg: PortCfg) -> tuple[proto.ConfigureAckWire, list[str]]
    def send_batch(self, cases: list[Case]) -> None
    def collect_batch(self, n_cases: int, timeout: float) -> BatchOutcome      # blocks until n results or BATCH_DONE
    def cov_sync(self, bitmap: bytes) -> None; def cov_get(self) -> bytes
    def drain_events(self) -> list[Event]
    def ping(self) -> bool
    def close(self) -> None
    epoch: int          # changes when the worker restarts
    caps: PortCaps
    xstats: list[str]
    events: list[Event] # everything received that was not a reply; drained by collect_batch too
```

Threading: one background reader thread per connection; `send_*` are safe to
call from the main thread. A `WORKER_RESTARTED` event bumps `epoch`; the
session layer (below) is responsible for re-running HELLO / CONFIGURE /
COV_SYNC. `WorkerClient` only records the event.

```python
# inventory.py
@dataclass
class HostSpec: name; addr; port=5199; user="root"; ssh_opts: list[str]; supervisor: str; builds: dict[str, str]
@dataclass
class PortSpec: name; host; bdf; build="rel"; flags=0; watchdog_ms=30000; lcore=0; eal_extra=""; open: OpenRequest
@dataclass
class GroupSpec: name; ports: list[str]; mode="pair"   # pair | fanout | loop | txonly
class Inventory: hosts: dict[str, HostSpec]; ports: dict[str, PortSpec]; groups: dict[str, GroupSpec]
    @classmethod load(path) -> Inventory        # YAML if PyYAML is installed, else JSON; $PMDFUZZ_INVENTORY
    def save(path) -> None
    def port(self, name) -> PortSpec; def host_of(port_name) -> HostSpec

# deploy.py
def deploy_host(host: HostSpec, dpdk_tree: str, builds: list[str], remote_root="/opt/pmdfuzz", dry_run=False) -> DeployResult
def supervisor_ctl(host: HostSpec, action: str) -> tuple[int, str]      # start | stop | restart | status
# uses ssh / scp / rsync through subprocess; no paramiko

# fake.py
class FakeHost:
    """Supervisor plus simulated workers speaking the real protocol on 127.0.0.1.
    Fault knobs: loss, dup, reorder, latency_us, crash_at (case id), crash_after (Nth case),
    hang_at, hang_after, anomaly (code injected into results), cov (callable case -> list[int] new edges).
    It does not implement INJECT."""
    def __init__(self, ports: list[str], wire_groups: list[list[str]] | None = None, **knobs)
    def start(self) -> tuple[str, int]       # bound address
    def stop(self) -> None
```

## pmdfuzz.store

```python
class Store:                       # sqlite
    def __init__(self, path)
    def start_run(self, name: str, config: dict) -> int
    def add_case(self, run_id: int, case: Case, origin: str) -> None
    def add_result(self, run_id: int, result: CaseResult) -> None
    def add_finding(self, run_id: int, finding) -> int
    def finish_run(self, run_id: int, stats: dict) -> None
    def findings(self, run_id: int) -> list[dict]; def stats(self, run_id: int) -> dict
class Corpus:                      # directory of case JSON files + index
    def __init__(self, directory)
    def add(self, case: Case, reason: str) -> str
    def load_all(self) -> list[Case]
    def sample(self, rng, n) -> list[Case]
    def __len__(self) -> int
class CrashStore:                  # crashes/<id>/{case.json, env.json, worker.log, meta.json}
    def add(self, kind: str, case: Case, env: dict, log: str, meta: dict) -> str
    def list(self) -> list[dict]; def load(self, bundle_id) -> tuple[Case, dict]
class RunDir:                      # runs/<id>/{run.json, cases/, findings/, cov.bin, logs/}
```

`finding` (produced by pmdfuzz.oracle) is a dataclass with at least:
`kind: str, severity: str, title: str, detail: str, signature: str, case_id: int, worker: str, evidence: dict`.

## pmdfuzz.gen

```python
# packet.py — pure-Python header builders and checksums
def ether(dst, src, ethertype) -> bytes; def vlan(tci, tpid=0x8100) -> bytes
def ipv4(src, dst, proto, payload_len, ttl=64, tos=0, ident=0, flags_frag=0) -> bytes
def ipv6(src, dst, nxt, payload_len, hop=64, tc=0, flow=0) -> bytes
def tcp(sport, dport, seq=0, ack=0, flags=0x02, window=65535, options=b"") -> bytes
def udp(sport, dport, payload_len) -> bytes; def sctp(sport, dport, vtag=0, chunks=b"") -> bytes
def icmp(typ=8, code=0, ident=0, seq=0) -> bytes; def arp(...) -> bytes
def vxlan(vni, src_port=4789, flags=0x08) -> bytes; def geneve(vni, proto, options=b"") -> bytes
def gre(protocol, key=None, seq=None) -> bytes; def gtp_u(teid, payload_len) -> bytes
def mpls(label, tc=0, s=1, ttl=64) -> bytes; def pppoe(session_id, protocol, payload_len) -> bytes
def ipv4_checksum(hdr) -> int; def pseudo_header_checksum(src, dst, proto, length) -> int
def tcp_checksum(src, dst, tcp_bytes) -> int; def udp_checksum(src, dst, udp_bytes) -> int
def sctp_crc32c(data) -> int

# templates.py
@dataclass
class Template: name; description; kind ("plain"|"vlan"|"qinq"|"tunnel"|"jumbo"|...); offloads: tuple[str,...]
TEMPLATES: dict[str, Template]        # includes offloaded and non-offloaded variants
def build_pkt(template, rng, *, caps: PortCaps|None=None, payload_len=None, segs=None, overrides=None) -> Pkt
    # fills Pkt.truth, applies the byte preparation the offload flags require
    # (zero IP checksum, pseudo-header checksum, zero SCTP CRC), sets tag_off

# seeds.py
def build_seed_corpus(caps: PortCaps|None=None, profile=None) -> list[Case]
def write_seeds(directory, cases) -> list[str]

# pcap.py
def read_pcap(path) -> list[bytes]; def write_pcap(path, frames) -> None
def pkt_from_frame(frame: bytes, meta: MbufMeta | None = None) -> Pkt
```

## pmdfuzz.mut

```python
# base.py
@dataclass
class MutContext: rng: random.Random; caps: PortCaps | None; abi: Abi; profile: Profile
                   protect_l2: bool = False; form: str | None = None
class Mutator:
    name: str; weight: float
    def mutate(self, case: Case, ctx: MutContext) -> Case: ...      # returns a new Case
# meta.py / topo.py / bytes.py / config.py / seq.py / hw.py
META_MUTATORS, TOPO_MUTATORS, BYTES_MUTATORS, CONFIG_MUTATORS, SEQ_MUTATORS, HW_MUTATORS: list[Mutator]
# engine.py
def default_mutators() -> list; def mock_mutators() -> list      # the latter adds HW_MUTATORS
def applicable(mutator, case: Case) -> bool
    # a mutator's `needs` ("any" | "packets" | "hw"; None = packets for meta/topo/bytes,
    # "any" for the others) against what the case carries
class MutationEngine:
    def __init__(self, seed: int, profile: Profile | None = None, mutators: list[Mutator] | None = None)
    def pick(self, k: int, case: Case | None = None) -> list[Mutator]
    def mutate(self, case: Case, caps: PortCaps | None = None, k: int | None = None,
               form: str | None = None) -> Case
        # stacks k (1..3, weighted) mutators that apply to the case;
        # records provenance {"parent", "mutators", "seed"}; form = mock entry layout
# profiles/hinic3.py
@dataclass
class Profile: name; nb_segs: list[int]; tso_segsz: list[int]; l2_len: list[int]; l3_len: list[int]; l4_len: list[int]
    data_len: list[int]; pkt_len: list[int]; desc: list[int]; mtu: list[int]; thresh: list[int]
    devargs: dict[str, tuple[int, int]]; flow_items: list[str]; flow_actions: list[str]; notes: list[str]
def get_profile(caps: PortCaps | None) -> Profile          # hinic3 when pmd_name == net_hinic3, else generic
```

## pmdfuzz.sched

```python
# topology.py
@dataclass
class Port: name: str; spec: PortSpec; client: WorkerClient; caps: PortCaps
@dataclass
class ProbeResult: matrix: dict[tuple[str, str], tuple[int, int]]; sent: int; notes: list[str]
class LinkGroup:
    def __init__(self, spec: GroupSpec, ports: list[Port])
    def probe(self, n: int = 1000) -> ProbeResult
    def choose(self, rng, mode: str | None = None) -> tuple[Port, list[Port]]     # (sender, receivers)
# session.py
@dataclass
class Outcome: case: Case; tx: CaseResult | None; rx: dict[str, CaseResult]; events: list[Event]; duration_us: int
                   tx_port: str; notes: list; forms: dict | None   # forms: mock entry layout per port
class WorkerFault(Exception): port: str; kind: str ("crash"|"hang"|"lost"); case_id: int; event: Event | None
class Session:
    def __init__(self, inventory: Inventory, group: str, tag_key: int | None = None)
    def open(self) -> None                 # OPEN + HELLO + COV_SYNC on every port
    def close(self) -> None
    def resync(self, port: str) -> None    # after a restart: HELLO, CONFIGURE, COV_SYNC
    def run_sync(self, case: Case) -> Outcome
    def run_batch(self, cases: list[Case]) -> list[Outcome]      # bisects a batch when it reports anomalies
    ports: dict[str, Port]
# campaign.py
@dataclass
class CampaignConfig: name; group; mode ("sync"|"batch"); batch_size; duration_s; max_cases; max_findings
    seed; seeds: list[str]; strategy: str ("blackbox"|"coverage"|"control"); stop_on_finding: bool; profile: str | None
class Campaign:
    def __init__(self, config, session, engine=None, feedback=None, store=None, corpus=None,
                 triage=None, crashes=None, clock=time.monotonic, log=print)
    def run(self) -> RunSummary
# config.py
def load_campaign(path) -> CampaignConfig
```

Seeds, in order: the configured files and directories, the corpus, the
generator's corpus (`pmdfuzz.gen.seeds.build_seed_corpus`), four plain packets
as a last resort. A mock port adds its INJECT seeds (`pmdfuzz.mock.cases`).
`strategy` picks the novelty weights (`STRATEGY_WEIGHTS` in `sched/config.py`);
"control" also restricts the engine to port settings, operation sequences and
hardware descriptors (`sched/cli.py`).

Dependencies: sched may import agent, gen, mut, oracle, feedback, triage, store, flow, mock.

## pmdfuzz.feedback

```python
class CoverageMap:
    def __init__(self, size: int = proto.COV_MAP_SIZE)
    def update(self, ids: list[int]) -> list[int]        # returns the ids that were new
    def merge(self, bitmap: bytes) -> list[int]
    def to_bytes(self) -> bytes; @classmethod from_bytes(cls, data) -> CoverageMap
    def edges(self) -> set[int]; def __len__(self) -> int          # number of edges seen
class AnomalyTracker:  def observe(self, anomalies: list[Anomaly]) -> list[str]   # new signatures
class ShapeTracker:    def observe(self, snap: RxSnap) -> bool                    # True when the shape is new
class SeedSelector:    def add(self, case: Case, novelty: float) -> None; def pick(self, rng) -> Case | None
class Feedback:        def __init__(self, cov_size=proto.COV_MAP_SIZE, abi=None, weights=None)
                       # weights = (coverage, anomaly, shape) novelty weights; None = defaults
                       def observe(self, outcome) -> Observation; def coverage_for(self, port) -> CoverageMap
```

## pmdfuzz.oracle

```python
@dataclass
class Finding: kind: str; severity: str; title: str; detail: str; signature: str; case_id: int; worker: str; evidence: dict
def classify(anomaly: Anomaly, result: CaseResult, worker: str, case=None, caps: PortCaps | None = None) -> Finding | None
def findings_for_result(result: CaseResult, worker: str, case=None, caps: PortCaps | None = None) -> list[Finding]
def crash_finding(kind: str, case, worker: str, text: str) -> Finding
def predict_wire(pkt: Pkt, cfg: PortCfg, caps: PortCaps | None) -> list[bytes] | None
    # frames the PMD should put on the wire; None when an offload cannot be modelled
def compare_tx_rx(case: Case, tx: CaseResult, rx: dict[str, CaseResult], caps: dict[str, PortCaps]) -> list[Finding]
def compare_rx_pair(case: Case, a: CaseResult, b: CaseResult) -> list[Finding]
def expected_rx_meta(pkt: Pkt, cfg: PortCfg, caps: PortCaps | None) -> dict
```

## pmdfuzz.triage

```python
def reproduces(session, case, n=2, kinds=None, caps=None, predicate=None) -> bool
def findings_of(outcome, kinds=None, caps=None) -> list[Finding]
def confirm(session, case: Case, n: int = 3, kinds=None, caps=None) -> bool   # replays in sync mode, same finding n times
def minimize(session, case: Case, n: int = 2, max_steps: int = 200, kinds=None, caps=None) -> Case
def make_bundle(kind, case, session, env: dict, log: str) -> tuple[Case, dict]
def analyze_outcome(outcome, caps=None, case=None, forms=None) -> list[Finding]   # every finding of one executed case
```

`pmdfuzz/triage/cli.py` implements `replay` and `minimize`. `kinds` restricts
what counts as "the problem" to certain finding kinds ("crash", "hang" for a
worker fault); `forms` defaults to `outcome.forms`, which the session fills in
for mock ports.

## pmdfuzz.flow

```python
@dataclass
class FlowItem: type: int; spec: bytes; mask: bytes
@dataclass
class FlowAction: type: int; conf: bytes
@dataclass
class FlowRule: attr: dict; pattern: list[FlowItem]; actions: list[FlowAction]
ITEM_TYPES: dict[str, int]; ACTION_TYPES: dict[str, int]       # 24.11 names -> values
ITEM_LAYOUT: dict[str, list[tuple[str, str]]]                 # field name -> struct format (for encode/decode)
ACTION_LAYOUT: dict[str, list[tuple[str, str]]]
def random_rule(rng, profile, valid: bool = True) -> FlowRule
def mutate_rule(rule, rng, profile) -> FlowRule
def to_ops(rule: FlowRule) -> list[Op]                        # FLOW_VALIDATE, FLOW_CREATE
```

## pmdfuzz.mock

Python model of the mock backend's hardware descriptors (`HwDesc` payloads):
`cqe.py` (the three entry layouts, pack/unpack, what the PMD derives),
`gen.py` (valid and edge entries), `mut.py` (field and raw mutators),
`cases.py` (`inject_case`, `inject_seeds(form, caps, seed)`, `rx_buf_len`),
`cli.py`.

An entry is one of three layouts, selected by the open options exactly as the
driver does (`form_from_eal_extra`): `separate` (ring, 8 x u32 host order,
owner = status bit 31), `sep_compact` (ring, compact fields, host order, owner
= word 0 bit 31), `compact` (16 or 8 bytes, big endian, at the head of the
receive buffer, no owner bit: the harness advances the consumer index).
`HwDesc.data` carries the bytes in the selected layout's own order and size.

## C agent

```
agent/include/fz_frame.h   frames (blocking + buffered)          done
agent/include/fz_case.h    cases, results, tags                  done
agent/include/fz_shm.h     supervisor/worker shared page         done
agent/common/*.c           DPDK-free implementations             done

agent/supervisor/   pmdfuzz-supervisor  (no DPDK; TCP server, worker lifecycle,
                    watchdog, crash collection, sysfs listing, recovery ladder)
agent/worker/       pmdfuzz-worker      (real NIC through the DPDK ethdev API)
agent/mock/         pmdfuzz-mock        (hinic3 PMD against its unit-test mock:
                    no NIC, arbitrary mbufs to xmit, arbitrary CQEs to recv)
```

Worker command line: the supervisor passes the EAL arguments itself, after
`--`; a worker must not add its own.

```
pmdfuzz-worker --fd 3 --shm-fd 4 --bdf 0000:3b:00.0 --lcore <n>
               [--mbuf-count N] [--mbuf-cache N] [--data-room N] [--priv-size N] [--no-huge]
               -- -l <lcore> [-a <bdf>] --file-prefix fzsup<sid>e<epoch> [--no-huge] [--no-pci] <eal_extra>
```

Both backends answer the same messages (`HELLO`, `CONFIGURE`, `CASE_BATCH`,
`COV_SYNC`, `COV_GET`, `PING`, `CLOSE`) and report `FZ_WF_MOCK` in
`fz_worker_info.flags` when they simulate the device. The mock backend also
implements `FZ_ROLE_INJECT` and refuses `RX`, `TX_RX` and `ECHO` (no wire).
Its options come from `fz_open_req.eal_extra`: `model=`, `rx_cqe_compact_en=`,
`feature_mask=`.

Mbuf operation handles are indices into a scratch table that is emptied at the
start of every case: `MBUF_ALLOC n` returns the index of the first mbuf,
`MBUF_CLONE` / `MBUF_COPY` the index of the first new one.

Build: `scripts/build_dpdk.sh` + `scripts/build_agent.sh` (real NIC),
`scripts/build_mock.sh` (no hardware), `scripts/install_supervisor.sh`.
`scripts/devcheck.py syntax` compiles the agent for Linux against the DPDK
headers without linking.
