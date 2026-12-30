"""JSON / YAML form of a case: names instead of numbers, hex for bytes.

This is what a person writes and what the corpus stores. The wire form
(pmdfuzz.wire) is produced from the model objects, so a case file and a case
on the wire are the same thing seen through two encodings.
"""

from __future__ import annotations

import json
import re

from .. import proto as P
from ..abi import Abi
from .case import Case, PortCfg, TxSpec
from .ops import NAME_BY_OPCODE, OPCODE_NAMES, Op
from .pkt import DynField, HwDesc, MbufMeta, Pkt, Seg, Truth

_ROLE = {int(r): r.name for r in P.Role}
_ROLE_BY_NAME = {r.name: int(r) for r in P.Role}
_TOPO = {int(t): t.name.lower() for t in P.Topology}
_TOPO_BY_NAME = {t.name.lower(): int(t) for t in P.Topology}
_SEGKIND = {int(k): k.name.lower() for k in P.SegKind}
_SEGKIND_BY_NAME = {k.name.lower(): int(k) for k in P.SegKind}
_HWKIND = {int(k): k.name.lower() for k in P.HwKind}
_HWKIND_BY_NAME = {k.name.lower(): int(k) for k in P.HwKind}

_CASE_FLAGS = {
    "CAPTURE_FULL": P.CASE_F_CAPTURE_FULL,
    "STOP_ON_ANOMALY": P.CASE_F_STOP_ON_ANOMALY,
    "SKIP_COV": P.CASE_F_SKIP_COV,
    "NO_CANARY": P.CASE_F_NO_CANARY,
    "ECHO_SWAP_MAC": P.CASE_F_ECHO_SWAP_MAC,
    "NO_DRAIN": P.CASE_F_NO_DRAIN,
    "NO_SANITY": P.CASE_F_NO_SANITY,
    "KEEP_MBUFS": P.CASE_F_KEEP_MBUFS,
}
_TX_FLAGS = {
    "CLONE_SEND": P.TX_F_CLONE_SEND,
    "NO_FREE": P.TX_F_NO_FREE,
    "DUMMY_TAIL": P.TX_F_DUMMY_TAIL,
}
_PKT_FLAGS = {"TAG": P.PKT_F_TAG, "NO_SANITY": P.PKT_F_NO_SANITY}
_CFG_FLAGS = {"FORCE": P.CFG_F_FORCE, "NEW_POOL": P.CFG_F_NEW_POOL}
_HW_FLAGS = {"VERBATIM": P.HW_F_VERBATIM}

_META_SCALARS = (
    "l2_len", "l3_len", "l4_len", "tso_segsz", "outer_l2_len", "outer_l3_len",
    "vlan_tci", "vlan_tci_outer", "packet_type", "rss", "fdir_lo", "fdir_hi",
    "timestamp", "userdata", "userdata2",
)
_OVERRIDES = ("pkt_len", "data_len", "nb_segs", "refcnt", "port", "priv_size",
              "data_off", "buf_len")
_TRUTH_FIELDS = ("l2_len", "l3_len", "l4_len", "outer_l2_len", "outer_l3_len",
                 "eth_type", "ip_proto", "outer_eth_type", "payload_off",
                 "vlan_tags", "template")
_CFG_SCALARS = (
    "mtu", "nb_rx_q", "nb_tx_q", "nb_rx_desc", "nb_tx_desc", "rx_free_thresh",
    "tx_free_thresh", "tx_rs_thresh", "lpbk_mode", "adv_flags", "pvid",
    "inner_vlan_tpid", "rx_drop_en", "rss_hf", "max_lro_pkt_size",
)


def _flags_out(mask: int, table: dict) -> list:
    """Names of the bits that are set, plus ``bitN`` for any bit with no name.

    Unnamed bits are kept so that a fuzzed flag value survives the round
    trip through this form.
    """
    out = sorted(name for name, bit in table.items() if bit and mask & bit)
    covered = 0
    for bit in table.values():
        covered |= bit
    for pos in range(32):
        if (mask & ~covered) & (1 << pos):
            out.append(f"bit{pos}")
    return out


def _flags_in(names, table: dict) -> int:
    out = 0
    for name in names or ():
        if name in table:
            out |= table[name]
            continue
        m = re.fullmatch(r"bit(\d{1,2})", str(name))
        if m and int(m.group(1)) < 32:
            out |= 1 << int(m.group(1))
            continue
        if isinstance(name, str) and name[:2].lower() == "0x":
            out |= int(name, 16)
            continue
        raise KeyError(f"unknown flag {name!r}; known: {sorted(table)}")
    return out


def _cfg_out(cfg: PortCfg, abi: Abi) -> dict:
    d = {name: getattr(cfg, name) for name in _CFG_SCALARS}
    d["tx_offloads"] = abi.names("tx_offload", cfg.tx_offloads)
    d["rx_offloads"] = abi.names("rx_offload", cfg.rx_offloads)
    if cfg.rss_hf:
        d["rss"] = abi.names("rss", cfg.rss_hf)
    if cfg.flags:
        d["flags"] = _flags_out(cfg.flags, _CFG_FLAGS)
    return d


def _cfg_in(d: dict, abi: Abi) -> PortCfg:
    kw = {name: int(d.get(name, getattr(PortCfg(), name))) for name in _CFG_SCALARS}
    kw["tx_offloads"] = abi.mask("tx_offload", d.get("tx_offloads", ()))
    kw["rx_offloads"] = abi.mask("rx_offload", d.get("rx_offloads", ()))
    kw["rss_hf"] = abi.mask("rss", d.get("rss", ()))
    kw["flags"] = _flags_in(d.get("flags"), _CFG_FLAGS)
    return PortCfg(**kw)


def _meta_out(meta: MbufMeta, abi: Abi) -> dict:
    d = {name: getattr(meta, name) for name in _META_SCALARS}
    if meta.ol_flags:
        d["ol_flags"] = abi.names("mbuf_tx", meta.ol_flags)
    overrides = meta.overrides
    if overrides:
        d["overrides"] = overrides
    if meta.dynfields:
        d["dynfields"] = [{"off": f.off, "size": f.size, "value": f.value}
                          for f in meta.dynfields]
    return d


def _meta_in(d: dict, abi: Abi) -> MbufMeta:
    kw = {name: int(d.get(name, 0)) for name in _META_SCALARS}
    kw["ol_flags"] = abi.mask("mbuf_tx", d.get("ol_flags", ()))
    for name, value in (d.get("overrides") or {}).items():
        if name not in _OVERRIDES:
            raise KeyError(f"unknown mbuf override {name!r}")
        kw[name] = int(value)
    kw["dynfields"] = tuple(
        DynField(int(f["off"]), int(f["size"]), int(f["value"]))
        for f in d.get("dynfields", ()))
    return MbufMeta(**kw)


def _pkt_out(pkt: Pkt, abi: Abi) -> dict:
    d = {
        "topology": _TOPO[pkt.topology],
        "mbuf": _meta_out(pkt.meta, abi),
        "segs": [{
            "bytes": seg.payload.hex(),
            **({"kind": _SEGKIND[seg.kind]} if seg.kind != P.SegKind.DATA else {}),
            **({"data_off": seg.data_off} if seg.data_off is not None else {}),
            **({"buf_len": seg.buf_len} if seg.buf_len is not None else {}),
            **({"data_len": seg.data_len} if seg.data_len is not None else {}),
        } for seg in pkt.segs],
    }
    if pkt.repeat != 1:
        d["repeat"] = pkt.repeat
    if pkt.tag_off is not None:
        d["tag_off"] = pkt.tag_off
    if pkt.clone_count:
        d["clone_count"] = pkt.clone_count
    if pkt.flags:
        d["flags"] = _flags_out(pkt.flags, _PKT_FLAGS)
    if pkt.truth is not None:
        d["truth"] = {name: getattr(pkt.truth, name) for name in _TRUTH_FIELDS}
    return d


def _pkt_in(d: dict, abi: Abi) -> Pkt:
    segs = []
    for s in d["segs"]:
        segs.append(Seg(
            payload=bytes.fromhex(s.get("bytes", "")),
            kind=_SEGKIND_BY_NAME[s.get("kind", "data")],
            data_off=None if s.get("data_off") is None else int(s["data_off"]),
            buf_len=None if s.get("buf_len") is None else int(s["buf_len"]),
            data_len=None if s.get("data_len") is None else int(s["data_len"])))
    truth = d.get("truth")
    return Pkt(
        segs=tuple(segs), meta=_meta_in(d.get("mbuf", {}), abi),
        topology=_TOPO_BY_NAME[d.get("topology", "direct")],
        repeat=int(d.get("repeat", 1)),
        tag_off=None if d.get("tag_off") is None else int(d["tag_off"]),
        clone_count=int(d.get("clone_count", 0)),
        flags=_flags_in(d.get("flags"), _PKT_FLAGS),
        truth=Truth(**{name: truth[name] for name in _TRUTH_FIELDS if name in truth})
        if truth else None)


def case_to_dict(case: Case, abi: Abi | None = None) -> dict:
    abi = abi or Abi()
    d = {
        "id": case.case_id,
        "role": _ROLE[case.role],
        "port": _cfg_out(case.cfg, abi),
        "tx": {"queue": case.tx.queue, "cycles": case.tx.cycles,
               "gap_us": case.tx.gap_us, "drain_us": case.tx.drain_us},
    }
    if case.tx.flags:
        d["tx"]["flags"] = _flags_out(case.tx.flags, _TX_FLAGS)
    if case.name:
        d["name"] = case.name
    if case.flags:
        d["flags"] = _flags_out(case.flags, _CASE_FLAGS)
    if case.timeout_us:
        d["timeout_us"] = case.timeout_us
    if case.expect_pkts:
        d["expect_pkts"] = case.expect_pkts
    if case.tag_lo is not None or case.tag_hi is not None:
        d["tag"] = [case.tag_lo, case.tag_hi]
    if case.hw_flags:
        d["hw_flags"] = _flags_out(case.hw_flags, _HW_FLAGS)
    if case.ops:
        d["ops"] = [{"op": NAME_BY_OPCODE.get(op.opcode, op.opcode),
                     **({"flags": op.flags} if op.flags else {}),
                     **({"args": op.args.hex()} if op.args else {})}
                    for op in case.ops]
    if case.pkts:
        d["pkts"] = [_pkt_out(pkt, abi) for pkt in case.pkts]
    if case.hw:
        d["hw"] = [{"kind": _HWKIND[h.kind], "bytes": h.data.hex(),
                    **({"flags": h.flags} if h.flags else {})}
                   for h in case.hw]
    if case.provenance:
        d["provenance"] = dict(case.provenance)
    return d


def case_from_dict(d: dict, abi: Abi | None = None) -> Case:
    abi = abi or Abi()
    tx = d.get("tx", {})
    ops = []
    for o in d.get("ops", ()):
        opcode = o["op"]
        code = OPCODE_NAMES[opcode] if isinstance(opcode, str) else int(opcode)
        ops.append(Op(code, bytes.fromhex(o.get("args", "")), int(o.get("flags", 0))))
    tag = d.get("tag")
    tag_lo = None if not tag or tag[0] is None else int(tag[0])
    tag_hi = None if not tag or len(tag) < 2 or tag[1] is None else int(tag[1])
    return Case(
        case_id=int(d["id"]), cfg=_cfg_in(d.get("port", {}), abi),
        pkts=tuple(_pkt_in(p, abi) for p in d.get("pkts", ())),
        ops=tuple(ops),
        hw=tuple(HwDesc(kind=_HWKIND_BY_NAME[h.get("kind", "cqe")],
                        data=bytes.fromhex(h.get("bytes", "")),
                        flags=int(h.get("flags", 0)))
                 for h in d.get("hw", ())),
        role=_ROLE_BY_NAME[d.get("role", "TX")],
        tx=TxSpec(queue=int(tx.get("queue", 0)), cycles=int(tx.get("cycles", 1)),
                  gap_us=int(tx.get("gap_us", 0)), drain_us=int(tx.get("drain_us", 0)),
                  flags=_flags_in(tx.get("flags"), _TX_FLAGS)),
        flags=_flags_in(d.get("flags"), _CASE_FLAGS),
        timeout_us=int(d.get("timeout_us", 0)),
        expect_pkts=int(d.get("expect_pkts", 0)),
        tag_lo=tag_lo, tag_hi=tag_hi,
        hw_flags=_flags_in(d.get("hw_flags"), _HW_FLAGS),
        name=d.get("name", ""), provenance=dict(d.get("provenance", {})))


def dumps(case: Case, abi: Abi | None = None, fmt: str = "json") -> str:
    """Serialize a case to text. ``fmt`` is "json" or "yaml" (needs PyYAML)."""
    d = case_to_dict(case, abi)
    if fmt == "json":
        return json.dumps(d, indent=2, sort_keys=True)
    if fmt == "yaml":
        try:
            import yaml
        except ImportError:
            raise RuntimeError("YAML output needs PyYAML; use JSON instead") from None
        return yaml.safe_dump(d, sort_keys=True, allow_unicode=True)
    raise ValueError(f"unknown format {fmt!r}")


def loads(text: str, abi: Abi | None = None) -> Case:
    """Parse a case from JSON, or from YAML when PyYAML is installed."""
    try:
        d = json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError:
            raise
        d = yaml.safe_load(text)
    return case_from_dict(d, abi)


def save(path, case: Case, abi: Abi | None = None) -> None:
    fmt = "yaml" if str(path).endswith((".yaml", ".yml")) else "json"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(dumps(case, abi, fmt))


def load(path, abi: Abi | None = None) -> Case:
    with open(path, encoding="utf-8") as fh:
        return loads(fh.read(), abi)
