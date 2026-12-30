"""``pmdfuzz mock`` command line."""

import json

import pytest

from pmdfuzz.mock import cqe as C
from pmdfuzz.mock import cli


def test_cqe_builds_and_prints_fields_and_hex(capsys):
    rc = cli.main("mock", ["cqe", "--form", "compact", "--len", "128", "--vlan", "200"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "form: compact (big endian dwords, 16 bytes)" in out
    assert "hex:" in out
    assert "length" in out and "vlan_offload" in out
    assert "(not read)" in out            # ts_flag, pkt_mc, rx_down
    assert "pkt_len" in out and "packet_type" in out


def test_cqe_hex_round_trip(capsys):
    assert cli.main("mock", ["cqe", "--form", "separate", "--len", "1500",
                             "--csum", "tcp", "--lro", "3", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["form"] == "separate" and doc["size"] == 64
    assert doc["fields"]["pkt_len"] == 1500
    assert doc["fields"]["csum_err"] == C.CSUM_TCP_ERR
    assert doc["fields"]["num_lro"] == 3
    assert doc["pmd_view"]["tso_segsz"] == 500
    assert cli.main("mock", ["cqe", "--form", "separate", "--hex", doc["hex"],
                             "--json"]) == 0
    again = json.loads(capsys.readouterr().out)
    assert again["fields"] == doc["fields"]
    assert again["pmd_view"] == doc["pmd_view"]


def test_cqe_options(capsys):
    assert cli.main("mock", ["cqe", "--not-done", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["fields"]["rxdone"] == 0 and doc["pmd_view"]["done"] is False
    assert cli.main("mock", ["cqe", "--form", "sep_compact", "--not-done",
                             "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["fields"]["rx_down"] == 0 and doc["pmd_view"]["done"] is False
    assert cli.main("mock", ["cqe", "--form", "compact", "--cqe-len", "8",
                             "--cqe-type", "separate", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["size"] == 8
    assert doc["pmd_view"]["data_off_adjust"] == 0
    assert cli.main("mock", ["cqe", "--csum", "0x41", "--vlan", "0x10",
                             "--no-vlan-en", "--rss-type", "0", "--size", "32",
                             "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["size"] == 32
    assert doc["fields"]["csum_err"] == 0x41
    assert doc["fields"]["vlan_en"] == 0 and doc["fields"]["vlan"] == 0x10
    assert doc["pmd_view"]["rss_flag"] is False


def test_cqe_vlan_enable_default(capsys):
    # no tag: the enable bit stays clear unless asked for
    assert cli.main("mock", ["cqe", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["fields"]["vlan_en"] == 0
    assert cli.main("mock", ["cqe", "--vlan", "5", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["fields"]["vlan_en"] == 1
    assert cli.main("mock", ["cqe", "--vlan-en", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["fields"]["vlan_en"] == 1 and doc["pmd_view"]["vlan_flags"] == 0


def test_cqe_rejects_bad_input(capsys):
    assert cli.main("mock", ["cqe", "--hex", "zz"]) == 2
    assert "not valid hex" in capsys.readouterr().err
    assert cli.main("mock", ["cqe", "--csum", "nonsense"]) == 2
    assert cli.main("mock", ["cqe", "--pkt-type", "nonsense"]) == 2
    assert cli.main("mock", ["cqe", "--form", "compact", "--pkt-type", "DHCP"]) == 2
    with pytest.raises(SystemExit) as exc:
        cli.main("mock", ["cqe", "--form", "nonsense"])
    assert exc.value.code == 2


def test_layout(capsys):
    assert cli.main("mock", ["layout"]) == 0
    out = capsys.readouterr().out
    for form in C.FORMS:
        assert f"{form}:" in out
    assert "big endian" in out and "little endian" in out
    assert cli.main("mock", ["layout", "--form", "compact"]) == 0
    out = capsys.readouterr().out
    assert "separate" not in out and "length" in out


def test_dispatch(capsys):
    assert cli.main("mock", []) == 0
    assert "usage: pmdfuzz mock" in capsys.readouterr().out
    assert cli.main("mock", ["--help"]) == 0
    assert cli.main("mock", ["nonsense"]) == 2
    assert cli.main("other", ["cqe"]) == 2
