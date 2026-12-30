"""Campaign configuration."""

from __future__ import annotations

import json

import pytest

from pmdfuzz.sched import CampaignConfig, config_from_dict, load_campaign


def test_defaults_are_usable():
    cfg = CampaignConfig(group="g")
    assert cfg.validate() == []
    assert cfg.mode == "sync" and cfg.strategy == "blackbox"
    assert cfg.batch_size == 16 and cfg.minimize and cfg.replay_on_fault
    assert cfg.max_consecutive_faults == 10


def test_validation_reports_every_problem():
    cfg = CampaignConfig(group="", mode="sometimes", strategy="magic", batch_size=0,
                         duration_s=-1, max_cases=-1, max_findings=-1, progress_every=0)
    problems = cfg.validate()
    assert len(problems) == 6
    assert any("mode" in p for p in problems) and any("group" in p for p in problems)


def test_from_dict_coerces_types_and_reports_unknown_keys():
    cfg, unknown = config_from_dict({
        "name": "x", "group": "g", "duration_s": "30", "seed": "7", "batch_size": "4",
        "max_cases": "10", "max_findings": "2", "rx_window_us": "1000",
        "progress_every": "5", "stop_on_finding": 1, "minimize": 0, "replay_on_fault": 1,
        "seeds": "a.json", "surprise": True,
    })
    assert unknown == ["surprise"]
    assert cfg.duration_s == 30.0 and cfg.seed == 7 and cfg.batch_size == 4
    assert cfg.max_cases == 10 and cfg.max_findings == 2 and cfg.rx_window_us == 1000
    assert cfg.progress_every == 5
    assert cfg.stop_on_finding is True and cfg.minimize is False
    assert cfg.replay_on_fault is True and cfg.seeds == ["a.json"]


def test_from_dict_accepts_a_nested_campaign_key():
    cfg, unknown = config_from_dict({"campaign": {"group": "g", "mode": "batch"}})
    assert cfg.group == "g" and cfg.mode == "batch" and unknown == []


def test_to_dict_round_trips():
    cfg = CampaignConfig(name="n", group="g", seeds=["a", "b"], profile="hinic3")
    again, unknown = config_from_dict(cfg.to_dict())
    assert again == cfg and unknown == []


def test_load_json(tmp_path):
    path = tmp_path / "campaign.json"
    path.write_text(json.dumps({"name": "c", "group": "g", "duration_s": 5}), encoding="utf-8")
    cfg = load_campaign(str(path))
    assert cfg.name == "c" and cfg.group == "g" and cfg.duration_s == 5.0


def test_load_yaml(tmp_path):
    pytest.importorskip("yaml")
    path = tmp_path / "campaign.yaml"
    path.write_text("name: c\ngroup: g\nmode: batch\nbatch_size: 8\nseeds:\n  - a.json\n",
                    encoding="utf-8")
    cfg = load_campaign(str(path))
    assert cfg.mode == "batch" and cfg.batch_size == 8 and cfg.seeds == ["a.json"]


def test_load_rejects_unknown_keys_and_bad_values(tmp_path):
    path = tmp_path / "c.json"
    path.write_text(json.dumps({"group": "g", "nope": 1}), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown keys: nope"):
        load_campaign(str(path))
    path.write_text(json.dumps({"group": "g", "mode": "fast"}), encoding="utf-8")
    with pytest.raises(ValueError, match="mode"):
        load_campaign(str(path))
    path.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    with pytest.raises(ValueError, match="mapping"):
        load_campaign(str(path))


def test_every_strategy_has_a_novety_weighting():
    from pmdfuzz.sched.config import STRATEGIES, STRATEGY_WEIGHTS
    assert set(STRATEGY_WEIGHTS) == set(STRATEGIES)
    cov = STRATEGY_WEIGHTS["coverage"]
    black = STRATEGY_WEIGHTS["blackbox"]
    # coverage-guided: new edges count for more than they do by default
    assert black is None or cov[0] > black[0]
    assert STRATEGY_WEIGHTS["control"][2] == 0.0       # what the wire looks like does not count


def test_campaign_feedback_follows_the_strategy():
    from pmdfuzz.sched import Campaign
    from pmdfuzz.sched.config import STRATEGY_WEIGHTS
    for strategy in ("blackbox", "coverage", "control"):
        campaign = Campaign(CampaignConfig(group="g", strategy=strategy), session=None)
        assert campaign.feedback.weights == (STRATEGY_WEIGHTS[strategy]
                                             or campaign.feedback.weights)
    assert Campaign(CampaignConfig(group="g", strategy="coverage"),
                    session=None).feedback.weights == (3.0, 1.0, 0.25)


def test_control_strategy_mutates_only_the_control_plane():
    from types import SimpleNamespace

    from pmdfuzz.mut import CONFIG_MUTATORS, HW_MUTATORS, SEQ_MUTATORS
    from pmdfuzz.sched import cli

    def session(mock: bool):
        return SimpleNamespace(ports={"A": SimpleNamespace(caps=None, mock=mock)})

    logs: list = []
    engine = cli._make_engine(CampaignConfig(group="g", strategy="control"),
                              session(False), logs.append)
    assert engine is not None
    assert {id(m) for m in engine.mutators} == {id(m) for m in CONFIG_MUTATORS + SEQ_MUTATORS}
    engine = cli._make_engine(CampaignConfig(group="g", strategy="control"),
                              session(True), logs.append)
    assert {id(m) for m in engine.mutators} == {id(m) for m in
                                                CONFIG_MUTATORS + SEQ_MUTATORS + HW_MUTATORS}


def test_named_profile_is_used_when_configured():
    from types import SimpleNamespace

    from pmdfuzz.mut import HINIC3
    from pmdfuzz.sched import cli
    logs: list = []
    engine = cli._make_engine(CampaignConfig(group="g", profile="hinic3"),
                              SimpleNamespace(ports={"A": SimpleNamespace(caps=None, mock=False)}),
                              logs.append)
    assert engine.profile is HINIC3
    logs.clear()
    cli._make_engine(CampaignConfig(group="g", profile="nope"),
                     SimpleNamespace(ports={"A": SimpleNamespace(caps=None, mock=False)}),
                     logs.append)
    assert any("unknown mutator profile" in line for line in logs)
