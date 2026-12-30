"""``pmdfuzz mock ...``: build and inspect completion entries."""

from __future__ import annotations

import argparse
import json
import sys

from . import cqe as C
from . import gen


def _int(text: str) -> int:
    return int(text, 0)


def _csum(text: str, form: str) -> int:
    table = C.CSUM_NAMES if form == C.FORM_SEPARATE else C.CCSUM_NAMES
    try:
        return int(text, 0)
    except ValueError:
        key = text.lower()
        if key not in table:
            raise argparse.ArgumentTypeError(
                f"unknown checksum status {text!r}; known: {sorted(table)}")
        return table[key]


def _cmd_cqe(argv) -> int:
    ap = argparse.ArgumentParser(
        prog="pmdfuzz mock cqe",
        description="Build one hinic3 receive completion entry, or dump one "
                    "given with --hex, as fields and hex.")
    ap.add_argument("--form", choices=C.FORMS, default=C.FORM_SEPARATE,
                    help="which entry layout the queue under test uses")
    ap.add_argument("--hex", dest="hexdata",
                    help="dump these bytes instead of building an entry")
    ap.add_argument("--len", type=int, default=64, help="packet length field")
    ap.add_argument("--not-done", action="store_true",
                    help="clear the owner bit (RXDONE / rx_down)")
    ap.add_argument("--csum", default="good",
                    help="checksum status: a name or a number "
                         "(ring: good ip tcp udp igmp icmpv4 icmpv6 sctp bypass "
                         "other l3_l4; compact: good l3_l4 other bypass)")
    ap.add_argument("--vlan", type=_int, default=0, help="VLAN tag field")
    ap.add_argument("--no-vlan-en", action="store_true",
                    help="do not set the VLAN-enable bit")
    ap.add_argument("--vlan-en", action="store_true",
                    help="set the VLAN-enable bit even without a tag "
                         "(the default is to set it when --vlan is given)")
    ap.add_argument("--rss-hash", type=_int, default=0)
    ap.add_argument("--rss-type", type=_int, default=1,
                    help="RSS type field (ring form only)")
    ap.add_argument("--lro", type=int, default=0, help="LRO segment count")
    ap.add_argument("--pkt-type", default="TCP")
    ap.add_argument("--ip", default="IPV4", help="IPV4 or IPV6")
    ap.add_argument("--fmt", default="NO_ENC",
                    help="packet format: NO_ENC VXLAN NVGRE FC GPE GENEVE NSH IPIP")
    ap.add_argument("--enc-l3", type=int, default=0, help="encapsulated L3 type")
    ap.add_argument("--cqe-len", type=int, choices=(8, 16), default=16,
                    help="integrated entry length (compact forms)")
    ap.add_argument("--cqe-type", choices=("integrate", "separate"),
                    default="integrate", help="compact forms")
    ap.add_argument("--size", type=int, help="bytes to emit (default: the form's)")
    ap.add_argument("--buf-len", type=int, default=gen.DEFAULT_BUF_LEN,
                    help="RX buffer length, for the PMD view")
    ap.add_argument("--scattered", action="store_true",
                    help="the queue has scatter enabled, for the PMD view")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)

    form = args.form
    if args.hexdata is not None:
        try:
            data = bytes.fromhex(args.hexdata)
        except ValueError as exc:
            print(f"not valid hex: {exc}", file=sys.stderr)
            return 2
        entry = C.unpack(data, form)
    else:
        try:
            entry = C.build(
                form, args.len, done=not args.not_done,
                csum=_csum(args.csum, form), vlan_tci=args.vlan,
                vlan_en=(args.vlan != 0 or args.vlan_en) and not args.no_vlan_en,
                rss_hash=args.rss_hash,
                rss_type=args.rss_type, lro_num=args.lro,
                pkt_type=args.pkt_type, ip_type=args.ip, enc_l3_type=args.enc_l3,
                pkt_format=args.fmt,
                cqe_len=C.CQE_LEN_8BYTE if args.cqe_len == 8 else C.CQE_LEN_16BYTE,
                cqe_type=C.CQE_INTEGRATE if args.cqe_type == "integrate"
                else C.CQE_SEPARATE,
                size=args.size)
        except (KeyError, ValueError, argparse.ArgumentTypeError) as exc:
            print(f"cannot build the entry: {exc}", file=sys.stderr)
            return 2
    data = entry.pack()
    view = C.pmd_view(entry, buf_len=args.buf_len, scattered=args.scattered)
    read = set(C.fields_read(form))
    fields = entry.fields()

    if args.json:
        print(json.dumps({
            "form": form, "size": len(data), "hex": data.hex(),
            "fields": {name: fields[name] for name in fields},
            "read": sorted(read), "pmd_view": view,
        }, indent=2, sort_keys=True))
        return 0

    order = ("big" if C.BIG_ENDIAN[form] else "little")
    print(f"form: {form} ({order} endian dwords, {len(data)} bytes)")
    print(f"hex:  {data.hex()}")
    print("fields:")
    for name, value in fields.items():
        print(f"  {name:<16} 0x{value:x}" + ("" if name in read else "   (not read)"))
    print("pmd view:")
    for name in ("done", "pkt_len", "data_len", "nb_segs", "rx_buf_len",
                 "data_off_adjust", "csum_err", "vlan_tci", "ptype_index",
                 "rss_hash", "lro_num", "tso_segsz", "ol_flags"):
        if name in view:
            value = view[name]
            shown = f"0x{value:x}" if isinstance(value, int) and name in (
                "csum_err", "vlan_tci", "ptype_index", "ol_flags") else value
            print(f"  {name:<16} {shown}")
    print(f"  {'packet_type':<16} 0x{C.expected_ptype(view['ptype_index'], form):x}")
    return 0


def _cmd_layout(argv) -> int:
    ap = argparse.ArgumentParser(prog="pmdfuzz mock layout",
                                 description="Print the entry layouts.")
    ap.add_argument("--form", choices=C.FORMS, action="append")
    args = ap.parse_args(argv)
    for form in args.form or C.FORMS:
        print(C.describe(form))
        print(f"  read by the receive function: {', '.join(C.fields_read(form))}")
    return 0


def main(command: str, argv) -> int:
    if command != "mock":
        print(f"mock: unexpected command {command!r}", file=sys.stderr)
        return 2
    argv = list(argv)
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: pmdfuzz mock <cqe|layout> [options]\n"
              "  cqe     build or dump one completion entry\n"
              "  layout  print the field layout of each entry form\n"
              "Run 'pmdfuzz mock <command> --help' for the options.")
        return 0
    sub, rest = argv[0], argv[1:]
    if sub == "cqe":
        return _cmd_cqe(rest)
    if sub == "layout":
        return _cmd_layout(rest)
    print(f"mock: unknown subcommand {sub!r}", file=sys.stderr)
    return 2
