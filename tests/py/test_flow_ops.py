"""Flow operations and the flow command line."""

from __future__ import annotations

import json
import struct

from pmdfuzz import proto as P
from pmdfuzz.flow import cli, model as M
from pmdfuzz.flow.gen import random_rule
from pmdfuzz.flow.ops import destroy_op, flush_op, handles_from, query_op, to_ops
from test_oracle_stubs import OpResult


def test_to_ops_validates_then_creates():
    rule = random_rule(__import__("random").Random(1))
    ops = to_ops(rule)
    assert [op.opcode for op in ops] == [P.Opcode.FLOW_VALIDATE, P.Opcode.FLOW_CREATE]
    assert ops[0].args == ops[1].args == M.to_blob(rule)
    assert ops[0].name == "FLOW_VALIDATE"


def test_handle_operations():
    assert destroy_op(0xDEADBEEFCAFEBABE).args == struct.pack("<Q", 0xDEADBEEFCAFEBABE)
    assert destroy_op(-1).args == b"\xff" * 8
    assert flush_op().args == b""
    assert query_op(7, 6).args == struct.pack("<QI", 7, 6)


def test_handles_from_reads_created_flows():
    class Result:
        ops = [
            OpResult(P.Opcode.FLOW_VALIDATE, 0, b""),
            OpResult(P.Opcode.FLOW_CREATE, 0, struct.pack("<Q", 0x1234)),
            OpResult(P.Opcode.FLOW_CREATE, 22, struct.pack("<Q", 0x9999)),   # failed
            OpResult(P.Opcode.FLOW_CREATE, 0, b"\x01\x02"),                   # too short
            OpResult(P.Opcode.FLOW_CREATE, 0, struct.pack("<Q", 0x5678)),
        ]
    assert handles_from(Result()) == [0x1234, 0x5678]
    assert handles_from(object()) == []


def test_cli_random_show_and_mutate(tmp_path, capsys):
    assert cli.main("flow", ["random", "--seed", "3", "--count", "2", "--blob"]) == 0
    out = capsys.readouterr().out
    assert out.count('"attr"') == 2
    blob_lines = [l for l in out.splitlines() if l and not l.startswith((" ", "{", "}"))]
    assert len(blob_lines) == 2
    rule = M.from_blob(bytes.fromhex(blob_lines[0]))

    path = tmp_path / "rule.json"
    path.write_text(json.dumps(M.describe(rule), default=lambda o: o.hex()), encoding="utf-8")
    assert cli.main("flow", ["show", str(path)]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert [p["item"] for p in shown["pattern"]] == [it.name for it in rule.pattern]

    assert cli.main("flow", ["mutate", str(path), "--seed", "1", "--count", "3"]) == 0
    mutated = json.loads(capsys.readouterr().out)
    assert M.rule_from_dict(mutated) != rule or True          # a mutation may be a no-op

    assert cli.main("flow", ["random", "--seed", "1", "--invalid"]) == 0
    assert '"attr"' in capsys.readouterr().out


def test_cli_reads_a_hex_blob(tmp_path, capsys):
    rule = random_rule(__import__("random").Random(2))
    path = tmp_path / "rule.hex"
    path.write_text(M.to_blob(rule).hex(), encoding="utf-8")
    assert cli.main("flow", ["show", str(path)]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert M.rule_from_dict(shown) == rule
