"""Inventory loading, saving, lookups and validation."""

from __future__ import annotations

import json
import os
import sys

import pytest

from pmdfuzz.agent.client import OpenRequest
from pmdfuzz.agent.inventory import (ENV_VAR, GroupSpec, HostSpec, Inventory,
                                     PortSpec)

DATA = {
    "hosts": {
        "A": {"addr": "10.0.0.1", "user": "root", "port": 5200,
              "ssh_opts": ["-o", "BatchMode=yes"],
              "builds": {"rel": "/w/rel", "asan": "/w/asan"}},
        "B": {"addr": "10.0.0.2"},
    },
    "ports": {
        "A0": {"host": "A", "bdf": "0000:3b:00.0"},
        "A1": {"host": "A", "bdf": "0000:3b:00.1", "build": "asan",
               "watchdog_ms": 5000, "lcore": 3, "eal_extra": "rx_sw_rss=1"},
        "B0": {"host": "B", "bdf": "0000:3b:00.0"},
    },
    "groups": {
        "g0": {"ports": ["A0", "B0"], "mode": "pair"},
        "loop": {"ports": ["A1"], "mode": "loop"},
    },
}

EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "pmdfuzz", "agent", "examples")


def test_from_dict_builds_specs():
    inv = Inventory.from_dict(DATA)
    assert set(inv.hosts) == {"A", "B"} and set(inv.ports) == {"A0", "A1", "B0"}
    assert inv.hosts["A"].port == 5200 and inv.hosts["B"].user == "root"
    assert inv.hosts["A"].ssh_target == "root@10.0.0.1"
    assert inv.hosts["A"].build_path("asan") == "/w/asan"
    assert inv.hosts["B"].build_path("nope") == ""
    a1 = inv.port("A1")
    assert a1.open == OpenRequest(flags=0, watchdog_ms=5000, lcore=3,
                                  port_bdf="0000:3b:00.1", build_id="asan",
                                  eal_extra="rx_sw_rss=1")
    assert inv.group("g0") == GroupSpec("g0", ["A0", "B0"], "pair")
    assert inv.validate() == []


def test_dict_round_trip_is_stable():
    inv = Inventory.from_dict(DATA)
    again = Inventory.from_dict(inv.to_dict())
    assert again.to_dict() == inv.to_dict()
    assert again.port("A1").open == inv.port("A1").open


def test_json_text_and_file(tmp_path):
    inv = Inventory.from_dict(DATA)
    assert Inventory.from_text(json.dumps(inv.to_dict())).to_dict() == inv.to_dict()
    path = tmp_path / "inventory.json"
    inv.save(str(path))
    assert Inventory.load(str(path)).to_dict() == inv.to_dict()


def test_environment_variable(tmp_path, monkeypatch):
    path = tmp_path / "inventory.json"
    Inventory.from_dict(DATA).save(str(path))
    monkeypatch.setenv(ENV_VAR, str(path))
    assert len(Inventory.load().ports) == 3


def test_missing_path(monkeypatch):
    monkeypatch.delenv(ENV_VAR, raising=False)
    with pytest.raises(FileNotFoundError):
        Inventory.load()


def test_bad_text():
    with pytest.raises(ValueError):
        Inventory.from_text("[1, 2, 3]")
    with pytest.raises(ValueError):
        Inventory.from_text("hosts: [unclosed")


def test_yaml_round_trip(tmp_path):
    yaml = pytest.importorskip("yaml")
    inv = Inventory.from_dict(DATA)
    path = tmp_path / "inventory.yaml"
    inv.save(str(path))
    text = path.read_text(encoding="utf-8")
    assert yaml.safe_load(text)["ports"]["A1"]["build"] == "asan"
    assert Inventory.load(str(path)).to_dict() == inv.to_dict()
    assert Inventory.from_text(text).to_dict() == inv.to_dict()


def test_yaml_needs_pyyaml(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)
    path = tmp_path / "inventory.yaml"
    path.write_text("hosts:\n  A:\n    addr: 10.0.0.1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="PyYAML"):
        Inventory.load(str(path))
    with pytest.raises(RuntimeError, match="PyYAML"):
        Inventory.from_dict(DATA).save(str(path))


def test_explicit_open_request():
    inv = Inventory.from_dict({"ports": {"P": {
        "host": "A", "bdf": "0000:3b:00.0", "flags": 2,
        "open": {"flags": 4, "mempool_mbufs": 4096, "data_room_size": 4096}}}})
    port = inv.port("P")
    assert port.open.flags == 4 and port.open.mempool_mbufs == 4096
    assert port.open.data_room_size == 4096
    assert port.open.port_bdf == "0000:3b:00.0" and port.open.build_id == "rel"
    assert "open" in port.to_dict()
    assert port.to_dict()["open"]["mempool_mbufs"] == 4096


def test_validate_reports_problems():
    inv = Inventory.from_dict({
        "hosts": {"A": {"addr": "10.0.0.1", "builds": {"rel": "/w"}}},
        "ports": {"P": {"host": "ghost", "bdf": "x", "build": "asan"},
                  "Q": {"host": "A", "bdf": "y", "build": "rel"}},
        "groups": {"bad": {"ports": ["P", "Q", "nope"], "mode": "ring"},
                   "pair3": {"ports": ["P", "Q", "nope"], "mode": "pair"},
                   "loop2": {"ports": ["P", "Q"], "mode": "loop"}},
    })
    problems = inv.validate()
    assert any("unknown host 'ghost'" in p for p in problems)
    assert any("no build 'asan'" in p for p in problems)
    assert any("unknown mode 'ring'" in p for p in problems)
    assert any("unknown port 'nope'" in p for p in problems)
    assert any("mode pair needs exactly two ports" in p for p in problems)
    assert any("mode loop needs exactly one port" in p for p in problems)


def test_txonly_group_needs_exactly_one_port():
    inv = Inventory.from_dict({
        "hosts": {"A": {"addr": "10.0.0.1", "builds": {"rel": "/w"}}},
        "ports": {"P": {"host": "A", "bdf": "x"}, "Q": {"host": "A", "bdf": "y"}},
        "groups": {"solo": {"ports": ["P"], "mode": "txonly"},
                   "two": {"ports": ["P", "Q"], "mode": "txonly"}},
    })
    problems = inv.validate()
    assert len(problems) == 1
    assert "mode txonly needs exactly one port" in problems[0]


def test_lookup_errors():
    inv = Inventory.from_dict(DATA)
    with pytest.raises(KeyError, match="unknown port 'Z'"):
        inv.port("Z")
    with pytest.raises(KeyError, match="unknown group 'g9'"):
        inv.group("g9")
    orphan = Inventory.from_dict({"ports": {"P": {"host": "ghost", "bdf": "x"}}})
    with pytest.raises(KeyError, match="unknown host 'ghost'"):
        orphan.host_of("P")


def test_groups_as_a_list():
    inv = Inventory.from_dict({"groups": [{"name": "g", "ports": ["A0"]}]})
    assert inv.group("g").ports == ["A0"]


def test_example_inventory_is_valid():
    pytest.importorskip("yaml")
    inv = Inventory.load(os.path.join(EXAMPLES, "inventory.yaml"))
    assert inv.validate() == []
    assert set(inv.groups) == {"cable0", "switch0", "solo0", "mock0"}
    assert inv.group("solo0").mode == "txonly"
    mock = inv.port("M0")
    assert mock.build == "mock" and mock.open.flags == 16
    assert "rx_cqe_compact_en=0" in mock.open.eal_extra
    assert inv.port("A1").build == "asan"
    assert isinstance(inv.hosts["A"], HostSpec) and isinstance(inv.port("A0"), PortSpec)
