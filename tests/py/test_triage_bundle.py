"""Crash and hang bundles."""

from __future__ import annotations

from pmdfuzz import proto as P
from pmdfuzz.model import PortCaps
from pmdfuzz.sched import Port
from pmdfuzz.triage import make_bundle
from test_sched_stubs import tcp_case


class StubSession:
    group_name = "g"

    def __init__(self):
        self.ports = {
            "A": Port("A", None, None, PortCaps(pmd_name="net_hinic3", bdf="0000:3b:00.0",
                                                 mac="00:19:e5:00:00:00", dpdk_version="24.11.7",
                                                 git_hash="0a8ab69", build_flags=P.BUILD_ASAN,
                                                 max_mtu=9600, max_rx_queues=8)),
            "B": Port("B", None, None, PortCaps(pmd_name="net_hinic3", bdf="0000:3b:00.1")),
        }


def test_bundle_describes_the_case_and_the_ports():
    case = tcp_case(77)
    returned, meta = make_bundle("crash", case, StubSession(), {"kernel": "6.1"},
                                 "signal=11\n" + "x" * 100)
    assert returned is case
    assert meta["kind"] == "crash" and meta["case_id"] == 77 and meta["group"] == "g"
    assert meta["env"] == {"kernel": "6.1"}
    assert meta["log"].startswith("signal=11")
    assert meta["time"].endswith("+00:00") or meta["time"].endswith("Z")
    a = meta["ports"]["A"]
    assert a["pmd"] == "net_hinic3" and a["bdf"] == "0000:3b:00.0"
    assert a["dpdk_version"] == "24.11.7" and a["git_hash"] == "0a8ab69"
    assert a["build_flags"] == P.BUILD_ASAN and a["max_mtu"] == 9600
    assert meta["ports"]["B"]["pmd"] == "net_hinic3"


def test_bundle_keeps_only_the_tail_of_a_long_log():
    _case, meta = make_bundle("hang", tcp_case(1), StubSession(), {}, "y" * 200_000)
    assert len(meta["log"]) == 64 * 1024
    assert meta["log"] == "y" * (64 * 1024)


def test_bundle_of_a_session_without_ports():
    class Empty:
        ports: dict = {}

    _case, meta = make_bundle("lost", tcp_case(1), Empty(), {}, "")
    assert meta["ports"] == {} and meta["log"] == "" and meta["group"] == ""
