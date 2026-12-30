#!/usr/bin/env python3
"""Developer-side checks for the C agent that do not need a DPDK host.

    python scripts/devcheck.py syntax [--dpdk TREE] [--hinic3 DIR] [FILE ...]
        Compile agent sources with -fsyntax-only against the DPDK headers,
        targeting Linux, using the C compiler from the ``ziglang`` PyPI
        package. This catches typos and wrong DPDK API usage on a machine
        that cannot build DPDK itself. It does not link or run anything.

    python scripts/devcheck.py proto
        Build tests/c/test_proto.c for the host, run it, and compare its
        output with the Python codec.

Needs ``pip install ziglang``. The DPDK tree is only read. The tree is taken
from --dpdk, then $PMDFUZZ_DPDK_SRC, then "dpdk_src" in devcheck.json at the
repository root (machine specific, git-ignored).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# PMDFUZZ_DEVCHECK_CACHE lets several people (or agents) run this at once
# without racing on the compiler cache.
CACHE = os.environ.get("PMDFUZZ_DEVCHECK_CACHE") or os.path.join(
    tempfile.gettempdir(), "pmdfuzz-devcheck")

# Stand-in for the meson-generated header. Only the values that public
# headers depend on; good enough for syntax checks, never for a real build.
BUILD_CONFIG = """\
#ifndef _RTE_BUILD_CONFIG_H_
#define _RTE_BUILD_CONFIG_H_
#define RTE_EXEC_ENV_LINUX 1
#define RTE_EXEC_ENV_IS_LINUX 1
#define RTE_ENV_LINUX 1
#define RTE_FORCE_INTRINSICS 1
#define RTE_USE_C11_MEM_MODEL 1
#define RTE_VER_YEAR 24
#define RTE_VER_MONTH 11
#define RTE_VER_MINOR 7
#define RTE_VER_SUFFIX "-rc1"
#define RTE_VER_RELEASE 1
#define RTE_MACHINE "native"
#define RTE_ARCH_64 1
#define RTE_MAX_ETHPORTS 32
#define RTE_LIBEAL_USE_HPET 0
#define RTE_ENABLE_TRACE_FP 1
#define RTE_PKTMBUF_HEADROOM 128
#define RTE_MAX_VFIO_GROUPS 64
#define RTE_DRIVER_MEMPOOL_BUCKET_SIZE_KB 64
#define RTE_MAX_MEM_MB 524288
#define RTE_MBUF_REFCNT_ATOMIC 1
#define RTE_IOVA_IN_MBUF 1
#define RTE_MAX_LCORE 128
#define RTE_MAX_NUMA_NODES 8
#define RTE_EAL_PMD_PATH ""
#define RTE_EAL_VFIO 1
#define RTE_CACHE_LINE_SIZE 64
#define RTE_BUILD_SHARED_LIB 0
#endif
"""

BASE_CFLAGS = [
    "-std=gnu11", "-D_GNU_SOURCE", "-DALLOW_EXPERIMENTAL_API",
    "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-sign-compare",
]


def zig_cc() -> list[str]:
    try:
        import ziglang  # noqa: F401
    except ImportError:
        sys.exit("ziglang is not installed: pip install ziglang")
    return [sys.executable, "-m", "ziglang", "cc"]


def zig_env() -> dict:
    env = dict(os.environ)
    env.setdefault("ZIG_GLOBAL_CACHE_DIR", os.path.join(CACHE, "zig-global"))
    env.setdefault("ZIG_LOCAL_CACHE_DIR", os.path.join(CACHE, "zig-local"))
    return env


def devcheck_config() -> dict:
    cfg = os.path.join(ROOT, "devcheck.json")
    if os.path.exists(cfg):
        with open(cfg, encoding="utf-8") as fh:
            return json.load(fh)
    return {}


def dpdk_tree(arg: str | None) -> str:
    path = arg or os.environ.get("PMDFUZZ_DPDK_SRC") or devcheck_config().get("dpdk_src")
    if not path or not os.path.isdir(os.path.join(path, "lib")):
        sys.exit("no DPDK source tree: pass --dpdk, set PMDFUZZ_DPDK_SRC, or "
                 "put {\"dpdk_src\": \"...\"} in devcheck.json")
    return os.path.abspath(path)


def header_dirs(root: str, max_depth: int = 4) -> list[str]:
    """Directories under ``root`` that directly contain headers.

    Directories for other operating systems and other architectures are
    skipped so that the Linux x86 headers win. So are the ``generic``
    subdirectories: they hold the fallbacks that the architecture headers
    include by relative path, and putting them on the include path would
    shadow the architecture headers themselves.
    """
    out = []
    root = os.path.abspath(root)
    base_depth = root.rstrip(os.sep).count(os.sep)
    for dirpath, dirnames, filenames in os.walk(root):
        depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= max_depth:
            dirnames[:] = []
        parts = {p.lower() for p in dirpath.split(os.sep)}
        if (parts & {"freebsd", "windows", "arm", "loongarch", "ppc", "riscv"}
                or os.path.basename(dirpath) == "generic"):
            dirnames[:] = []
            continue
        if any(f.endswith(".h") for f in filenames):
            out.append(dirpath)
    return sorted(out)


def gen_include() -> str:
    gen = os.path.join(CACHE, "gen")
    os.makedirs(gen, exist_ok=True)
    path = os.path.join(gen, "rte_build_config.h")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(BUILD_CONFIG)
    return gen


def syntax(args) -> int:
    dpdk = dpdk_tree(args.dpdk)
    incs = [gen_include(), os.path.join(dpdk, "config")]
    # the architecture headers must come before everything else
    arch = os.path.join(dpdk, "lib", "eal", "x86", "include")
    if os.path.isdir(arch):
        incs.append(arch)
    incs += [d for d in header_dirs(os.path.join(dpdk, "lib")) if d != arch]
    for extra_tree in ("drivers/bus/pci", "drivers/net/hinic3"):
        d = os.path.join(dpdk, extra_tree)
        if os.path.isdir(d):
            incs += header_dirs(d)
    if args.hinic3 or devcheck_config().get("hinic3"):
        hinic3 = os.path.abspath(args.hinic3 or devcheck_config()["hinic3"])
        for sub in ("", "base", "mml", "htn", "stn", "test"):
            d = os.path.join(hinic3, sub)
            if os.path.isdir(d):
                incs.append(d)
        # the unit-test mock lives next to the driver directory, not inside it
        sibling = os.path.join(os.path.dirname(hinic3), "test")
        if os.path.isdir(sibling):
            incs.append(sibling)
    incs += [os.path.join(ROOT, "proto"), os.path.join(ROOT, "agent", "include")]
    for extra in args.include:
        incs.append(os.path.abspath(extra))
    # Compile to an object file rather than -fsyntax-only: zig's build
    # pipeline expects an object to come out and fails to cache one when the
    # compiler emits nothing.
    objdir = os.path.join(CACHE, "obj")
    os.makedirs(objdir, exist_ok=True)
    cmd = zig_cc() + ["-target", "x86_64-linux-gnu", "-c", "-mcpu=haswell",
                      "-include", "rte_config.h"]
    cmd += BASE_CFLAGS + [f"-I{d}" for d in incs]
    if args.define:
        cmd += [f"-D{d}" for d in args.define]
    files = args.files or sorted(
        os.path.join(dp, f)
        for dp, _dn, fn in os.walk(os.path.join(ROOT, "agent"))
        for f in fn if f.endswith(".c"))
    if not files:
        print("no C files to check")
        return 0

    def check(path: str):
        path = os.path.abspath(path)
        try:
            rel = os.path.relpath(path, ROOT)
        except ValueError:      # different drive on Windows
            rel = path
        obj = os.path.join(objdir, rel.replace(os.sep, "_").replace(":", "_") + ".o")
        proc = subprocess.run(cmd + ["-o", obj, path], capture_output=True,
                              text=True, env=zig_env())
        diag = "\n".join(l for l in proc.stderr.splitlines()
                         if "argument unused during compilation" not in l)
        return rel, proc.returncode, diag.strip()

    # Sequential on purpose: concurrent zig invocations race on its cache.
    failed = 0
    for path in files:
        rel, rc, diag = check(path)
        status = "ok  " if rc == 0 else "FAIL"
        print(f"[{status}] {rel}")
        if diag:
            print(diag)
        if rc != 0:
            failed += 1
    print(f"{len(files) - failed}/{len(files)} files passed the syntax check")
    return 1 if failed else 0


def _run(exe, *args):
    return subprocess.run([exe, *args], capture_output=True, text=True, env=zig_env())


def _make_cases():
    """Representative and random cases for the cross-check."""
    import random
    sys.path.insert(0, ROOT)
    from pmdfuzz import proto as P, wire
    from pmdfuzz.abi import Abi
    from pmdfuzz.model import (Case, DynField, HwDesc, MbufMeta, Op, Pkt, PortCfg,
                               Seg, TxSpec, make_op)
    abi = Abi()
    rng = random.Random(7)
    cases = []
    tx_flags = abi.mask("mbuf_tx", ["TX_IPV4", "TX_IP_CKSUM", "TX_TCP_CKSUM", "TX_TCP_SEG"])
    cases.append(Case(
        case_id=1,
        cfg=PortCfg(mtu=1500, tx_offloads=abi.mask("tx_offload", ["IPV4_CKSUM", "TCP_TSO"]),
                    rx_offloads=abi.mask("rx_offload", ["IPV4_CKSUM", "SCATTER"]),
                    nb_rx_q=2, nb_tx_q=3, nb_rx_desc=2048, nb_tx_desc=512,
                    rx_free_thresh=64, tx_free_thresh=32, tx_rs_thresh=16, lpbk_mode=1,
                    adv_flags=1, pvid=7, inner_vlan_tpid=0x88a8, rx_drop_en=1,
                    rss_hf=0x1f, max_lro_pkt_size=4096, flags=1),
        pkts=(Pkt(
            segs=(Seg(b"\x00" * 54), Seg(b"\xaa" * 1500, data_off=64),
                  Seg(b"", kind=P.SegKind.EMPTY, data_len=0),
                  Seg(b"\xbb" * 10, buf_len=512, data_len=7)),
            meta=MbufMeta(ol_flags=tx_flags, l2_len=14, l3_len=20, l4_len=20,
                          tso_segsz=1460, outer_l2_len=18, outer_l3_len=20,
                          vlan_tci=0x8100, vlan_tci_outer=0x88a8, packet_type=0x21,
                          rss=0xdeadbeef, fdir_lo=1, fdir_hi=2,
                          timestamp=0x0123456789abcdef, userdata=7, userdata2=8,
                          pkt_len=4000, data_len=54, nb_segs=9, refcnt=2, port=1,
                          priv_size=16, data_off=128, buf_len=2048,
                          dynfields=(DynField(88, 8, 0x1234), DynField(96, 4, 0xffffffff))),
            topology=P.Topology.CLONE, repeat=3, tag_off=54, clone_count=4,
            flags=P.PKT_F_TAG),),
        ops=(make_op("MTU_SET", 1500), Op(P.Opcode.FLOW_CREATE, b"\x01" * 37, 2)),
        hw=(HwDesc(P.HwKind.CQE, b"\x5a" * 64), HwDesc(P.HwKind.FILL, b"\x00" * 3, 1)),
        role=P.Role.TX, tx=TxSpec(queue=1, cycles=3, gap_us=10, drain_us=5000, flags=1),
        flags=P.CASE_F_CAPTURE_FULL, timeout_us=20000, expect_pkts=0, hw_flags=1,
        name="golden"))
    cases.append(Case(case_id=2, role=P.Role.RX, tag_lo=2, tag_hi=9,
                      expect_pkts=4, timeout_us=1000, flags=P.CASE_F_STOP_ON_ANOMALY))
    cases.append(Case(case_id=3, role=P.Role.INJECT,
                      hw=(HwDesc(P.HwKind.RAW, bytes(range(256))),)))
    for n in range(4, 24):
        n_segs = rng.randint(1, 5)
        segs = tuple(Seg(bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 300))),
                         kind=P.SegKind.EMPTY if rng.random() < 0.2 else P.SegKind.DATA,
                         data_off=rng.choice([None, 0, 64, 0xffff]),
                         buf_len=rng.choice([None, 0, 2048]),
                         data_len=rng.choice([None, 0, 1, 0xffff]))
                     for _ in range(n_segs))
        meta = MbufMeta(
            ol_flags=rng.getrandbits(64), l2_len=rng.randint(0, 127),
            l3_len=rng.randint(0, 511), l4_len=rng.randint(0, 255),
            tso_segsz=rng.choice([0, 1, 1460, 0x3fff]),
            outer_l2_len=rng.randint(0, 20), outer_l3_len=rng.randint(0, 40),
            vlan_tci=rng.getrandbits(16), vlan_tci_outer=rng.getrandbits(16),
            packet_type=rng.getrandbits(32), rss=rng.getrandbits(32),
            fdir_lo=rng.getrandbits(32), fdir_hi=rng.getrandbits(32),
            timestamp=rng.getrandbits(64), userdata=rng.getrandbits(64),
            userdata2=rng.getrandbits(64),
            pkt_len=rng.choice([None, 0, 65535, 65536]),
            data_len=rng.choice([None, 0, 1500]),
            nb_segs=rng.choice([None, 0, 1, 38, 255]),
            refcnt=rng.choice([None, 0, 1, 65535]),
            port=rng.choice([None, 0, 3]),
            priv_size=rng.choice([None, 0, 64]),
            data_off=rng.choice([None, 0, 128]),
            buf_len=rng.choice([None, 0, 2048]),
            dynfields=tuple(DynField(rng.randint(0, 200), rng.choice([1, 2, 4, 8]),
                                     rng.getrandbits(64))
                            for _ in range(rng.randint(0, 3))))
        cases.append(Case(
            case_id=n,
            cfg=PortCfg(mtu=rng.choice([0, 1500, 9600]),
                        tx_offloads=rng.getrandbits(22), rx_offloads=rng.getrandbits(21),
                        nb_rx_q=rng.randint(0, 4), nb_tx_q=rng.randint(0, 4),
                        nb_rx_desc=rng.choice([0, 128, 1024]), nb_tx_desc=rng.choice([0, 128, 1024]),
                        rx_free_thresh=rng.randint(0, 64), tx_free_thresh=rng.randint(0, 64),
                        tx_rs_thresh=rng.randint(0, 64), lpbk_mode=rng.randint(0, 2),
                        adv_flags=rng.randint(0, 7), pvid=rng.getrandbits(16),
                        inner_vlan_tpid=rng.getrandbits(16), rx_drop_en=rng.randint(0, 1),
                        rss_hf=rng.getrandbits(32), max_lro_pkt_size=rng.getrandbits(32),
                        flags=rng.randint(0, 3)),
            pkts=(Pkt(segs=segs, meta=meta, topology=rng.randint(0, 3),
                      repeat=rng.randint(0, 5),
                      tag_off=rng.choice([None, 0, 42]), clone_count=rng.randint(0, 3),
                      flags=rng.randint(0, 3)),),
            ops=tuple(Op(rng.randint(0, 60), bytes(rng.getrandbits(8)
                                                   for _ in range(rng.randint(0, 40))),
                         rng.randint(0, 1)) for _ in range(rng.randint(0, 3))),
            hw=tuple(HwDesc(rng.randint(0, 2), bytes(rng.getrandbits(8)
                                                     for _ in range(rng.randint(0, 80))))
                     for _ in range(rng.randint(0, 2))),
            role=rng.randint(0, 5),
            tx=TxSpec(queue=rng.randint(0, 3), cycles=rng.randint(0, 4),
                      gap_us=rng.getrandbits(20), drain_us=rng.getrandbits(20),
                      flags=rng.randint(0, 7)),
            flags=rng.getrandbits(8), timeout_us=rng.getrandbits(24),
            expect_pkts=rng.getrandbits(16), hw_flags=rng.randint(0, 1)))
    blob = wire.encode_batch(cases)
    return blob, cases


def _py_dump(blob: bytes) -> str:
    from pmdfuzz import proto as P, wire
    cases = wire.decode_batch(blob)

    def ov(v):
        return 0 if v is None else v

    out = [f"batch {len(cases)}"]
    for c in cases:
        g = c.cfg
        out.append(
            f"case {c.case_id} role={int(c.role)} flags={c.flags:x} timeout={c.timeout_us} "
            f"expect={c.expect_pkts} tag={c.tag_lo or 0},{c.tag_hi or 0} txflags={c.tx.flags:x} "
            f"tx={c.tx.queue},{c.tx.cycles},{c.tx.gap_us},{c.tx.drain_us} nops={len(c.ops)} "
            f"npkts={len(c.pkts)} nhw={len(c.hw)} hwflags={c.hw_flags:x}")
        out.append(
            f" cfg {g.flags} {g.mtu} {g.rx_offloads:x} {g.tx_offloads:x} {g.nb_rx_q} {g.nb_tx_q} "
            f"{g.nb_rx_desc} {g.nb_tx_desc} {g.rx_free_thresh} {g.tx_free_thresh} "
            f"{g.tx_rs_thresh} {g.lpbk_mode} {g.adv_flags} {g.pvid} {g.inner_vlan_tpid} "
            f"{g.rx_drop_en} {g.rss_hf:x} {g.max_lro_pkt_size}")
        for i, op in enumerate(c.ops):
            out.append(f" op {i} {op.opcode} {op.flags} {len(op.args)} {P.fnv1a32(op.args):08x}")
        for i, p in enumerate(c.pkts):
            m = p.meta
            tag = P.NO_TAG_OFF if p.tag_off is None else p.tag_off
            out.append(
                f" pkt {i} topo={int(p.topology)} flags={p.flags:x} repeat={p.repeat} tag={tag} "
                f"clones={p.clone_count} mask={wire.meta_to_wire(m).set_mask:x} ol={m.ol_flags:x} "
                f"l2={m.l2_len} l3={m.l3_len} l4={m.l4_len} tso={m.tso_segsz} ol2={m.outer_l2_len} "
                f"ol3={m.outer_l3_len} vlan={m.vlan_tci} vlano={m.vlan_tci_outer} "
                f"ptype={m.packet_type:x} rss={m.rss:x} fdir={m.fdir_lo:x},{m.fdir_hi:x} "
                f"ts={m.timestamp:x} ud={m.userdata:x},{m.userdata2:x} pktlen={ov(m.pkt_len)} "
                f"datalen={ov(m.data_len)} nbsegs={ov(m.nb_segs)} refcnt={ov(m.refcnt)} "
                f"port={ov(m.port)} priv={ov(m.priv_size)} dataoff={ov(m.data_off)} "
                f"buflen={ov(m.buf_len)} ndyn={len(m.dynfields)}")
            for j, d in enumerate(m.dynfields):
                out.append(f" dyn {j} {d.off} {d.size} {d.value:x}")
            for j, s in enumerate(p.segs):
                off = P.NO_TAG_OFF if s.data_off is None else s.data_off
                dlen = P.NO_DATA_LEN if s.data_len is None else s.data_len
                out.append(
                    f" seg {j} kind={int(s.kind)} flags=0 off={off} buf={s.buf_len or 0} "
                    f"dlen={dlen} len={len(s.payload)} fnv={P.fnv1a32(s.payload):08x}")
        for i, h in enumerate(c.hw):
            out.append(f" hw {i} kind={int(h.kind)} flags={h.flags} len={len(h.data)} "
                       f"fnv={P.fnv1a32(h.data):08x}")
    return "\n".join(out) + "\n"


def _check_result(hexstr: str) -> list[str]:
    import struct
    from pmdfuzz import proto as P
    errs = []
    r = P.decode_case_result(bytes.fromhex(hexstr))
    h = r["hdr"]
    want = dict(case_id=0x1122334455667788, status=P.Status.ANOMALY,
                flags=P.RES_F_RECONFIGURED, elapsed_us=1234, tx_sent=3,
                tx_not_sent=1, tx_freed=3, rx_count=2, n_op_results=2,
                n_anomalies=1, n_xstats=1, n_cov=3, n_rx=1)
    for k, v in want.items():
        if getattr(h, k) != v:
            errs.append(f"result.{k}: got {getattr(h, k)!r} want {v!r}")
    ops = r["ops"]
    if not (ops and ops[0][0].opcode == P.Opcode.FLOW_CREATE and ops[0][0].status == 0
            and ops[0][1] == struct.pack("<Q", 0xdeadbeefcafebabe)):
        errs.append(f"result.ops[0] wrong: {ops[:1]}")
    if not (len(ops) > 1 and ops[1][0].opcode == P.Opcode.MTU_SET and ops[1][0].status == 22
            and ops[1][1] == b""):
        errs.append(f"result.ops[1] wrong: {ops[1:2]}")
    an = r["anomalies"]
    if not (an and an[0][0].code == P.AnomalyCode.CANARY
            and an[0][0].severity == P.Severity.ERROR
            and an[0][1] == "tailroom canary at 2040: expected a5 found 00"):
        errs.append(f"result.anomalies[0] wrong: {an[:1]}")
    if r["xstats"] != [P.XstatDeltaWire(7, 0, -3)]:
        errs.append(f"result.xstats wrong: {r['xstats']}")
    if r["cov"] != [10, 20, 30]:
        errs.append(f"result.cov wrong: {r['cov']}")
    if len(r["rx"]) != 1:
        errs.append("result.rx count wrong")
    else:
        snap, segs, payload = r["rx"][0]
        payload_want = bytes([0xde, 0xad, 0xbe, 0xef, 1, 2])
        m = snap.meta
        checks = {
            "meta.set_mask": (m.set_mask, P.M_ALL),
            "meta.ol_flags": (m.ol_flags, 1 << 63),
            "meta.l2_len": (m.l2_len, 14), "meta.l3_len": (m.l3_len, 20),
            "meta.l4_len": (m.l4_len, 8), "meta.pkt_len": (m.pkt_len, 60),
            "meta.data_len": (m.data_len, 60), "meta.nb_segs": (m.nb_segs, 1),
            "meta.refcnt": (m.refcnt, 1), "meta.port": (m.port, 0),
            "meta.buf_len": (m.buf_len, 2048),
            "tag_case": (snap.tag_case, 0x1122334455667788),
            "rx_ns": (snap.rx_ns, 1700000000123456789),
            "tag_seq": (snap.tag_seq, 2),
            "payload_len": (snap.payload_len, 6),
            "payload_hash": (snap.payload_hash, P.fnv1a32(payload_want)),
            "n_segs": (snap.n_segs, 1), "tag_off": (snap.tag_off, 42),
            "flags": (snap.flags, P.RX_F_TAG_OK), "queue": (snap.queue, 1),
        }
        for k, (got, want_v) in checks.items():
            if got != want_v:
                errs.append(f"result.rx.{k}: got {got!r} want {want_v!r}")
        if segs != [P.RxSegWire(128, 60, 2048, 0)]:
            errs.append(f"result.rx.segs wrong: {segs}")
        if payload != payload_want:
            errs.append(f"result.rx.payload wrong: {payload!r}")
    return errs


def _check_hello(hexstr: str) -> list[str]:
    from pmdfuzz import proto as P
    errs = []
    info, flags, xstats = P.decode_worker_info(bytes.fromhex(hexstr))
    want = dict(dpdk_version=0x18110700, build_flags=P.BUILD_ASAN | P.BUILD_COV,
                flags=P.WF_HAS_COV | P.WF_HAS_CANARY | P.WF_HAS_FLOW,
                cov_map_size=P.COV_MAP_SIZE, max_rx_queues=8, max_tx_queues=8,
                min_rx_desc=128, max_rx_desc=16384, min_tx_desc=128, max_tx_desc=16384,
                min_mtu=256, max_mtu=9600, max_lro_pkt_size=65536, reta_size=256,
                n_ptypes=2, port_id=0, mempool_mbufs=8192, mempool_cache=256,
                data_room_size=2048, priv_size=0, headroom=128,
                rx_offload_capa=0x00000000000C25F7, tx_offload_capa=0x00000000001E31FF,
                rss_offload_capa=0x0000000000017FFC, tag_key=0x0123456789ABCDEF,
                dpdk_version_str="DPDK 24.11.7-rc1", pmd_name="net_hinic3",
                bdf="0000:3b:00.0",
                git_hash="0a8ab69cd6d2ad2afa454b81bc5942ca57597e1f",
                mac=bytes([0x00, 0x19, 0xE5, 0x01, 0x02, 0x03]),
                ptypes=(0x11, 0x21))
    for k, v in want.items():
        if getattr(info, k) != v:
            errs.append(f"hello.{k}: got {getattr(info, k)!r} want {v!r}")
    if flags != {"RTE_MBUF_F_TX_IPV4": 1 << 55, "RTE_ETH_TX_OFFLOAD_TCP_TSO": 1 << 5}:
        errs.append(f"hello.flags wrong: {flags}")
    if xstats != ["rx_q0_errors", "tx_q0_offload_errors"]:
        errs.append(f"hello.xstats wrong: {xstats}")
    return errs


def proto(args) -> int:
    src = os.path.join(ROOT, "tests", "c", "test_proto.c")
    codec = os.path.join(ROOT, "agent", "common", "fz_case.c")
    if not os.path.exists(src):
        sys.exit(f"missing {src}")
    exe = os.path.join(CACHE, "test_proto" + (".exe" if os.name == "nt" else ""))
    os.makedirs(CACHE, exist_ok=True)
    incs = [os.path.join(ROOT, "proto"), os.path.join(ROOT, "agent", "include")]
    cmd = zig_cc() + ["-std=gnu11", "-Wall", "-Wextra", "-Wno-unused-parameter"]
    cmd += [f"-I{d}" for d in incs] + ["-o", exe, src, codec]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=zig_env())
    if proc.returncode != 0:
        print(proc.stderr)
        return 1
    if proc.stderr.strip():
        print(proc.stderr.strip())

    blob, _cases = _make_cases()
    batch = os.path.join(CACHE, "golden_batch.bin")
    with open(batch, "wb") as fh:
        fh.write(blob)

    failures = []
    r = _run(exe, "dump", batch)
    if r.returncode != 0:
        failures.append(f"dump failed: {r.stderr.strip()}")
    else:
        want = _py_dump(blob)
        if r.stdout != want:
            got_lines, want_lines = r.stdout.splitlines(), want.splitlines()
            for i in range(max(len(got_lines), len(want_lines))):
                g = got_lines[i] if i < len(got_lines) else "<missing>"
                w = want_lines[i] if i < len(want_lines) else "<missing>"
                if g != w:
                    failures.append(f"dump line {i}:\n  C   : {g}\n  py  : {w}")
                    if len(failures) > 8:
                        break
    r = _run(exe, "result")
    if r.returncode != 0:
        failures.append(f"result failed: {r.stderr.strip()}")
    else:
        failures += _check_result(r.stdout.strip())
    r = _run(exe, "hello")
    if r.returncode != 0:
        failures.append(f"hello failed: {r.stderr.strip()}")
    else:
        failures += _check_hello(r.stdout.strip())
    r = _run(exe, "tag")
    if r.returncode != 0 or not r.stdout.startswith("tag ok"):
        failures.append(f"tag failed: {r.stdout}{r.stderr}")
    r = _run(exe, "fuzz", batch)
    if r.returncode != 0 or not r.stdout.startswith("fuzz ok"):
        failures.append(f"fuzz failed: {r.stdout}{r.stderr}")
    else:
        print(r.stdout.strip())

    for f in failures:
        print("FAIL:", f)
    if not failures:
        print(f"proto cross-check ok ({len(blob)} batch bytes)")
    return 1 if failures else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("syntax", help="syntax-check agent sources against DPDK headers")
    s.add_argument("--dpdk", help="DPDK source tree (headers only are read)")
    s.add_argument("--hinic3", help="hinic3 PMD source directory (adds its include paths)")
    s.add_argument("-I", "--include", action="append", default=[],
                   help="extra include directory (repeatable)")
    s.add_argument("-D", "--define", action="append", default=[],
                   help="extra preprocessor define (repeatable)")
    s.add_argument("files", nargs="*", help="C files to check (default: all of agent/)")
    s.set_defaults(func=syntax)
    p = sub.add_parser("proto", help="build and run the protocol codec cross-check")
    p.set_defaults(func=proto)
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
