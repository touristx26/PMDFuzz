"""Campaign configuration."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, fields

MODES = ("sync", "batch")
STRATEGIES = ("blackbox", "coverage", "control")

#: (coverage, anomaly, shape) weights of the novelty score per strategy.
#: "blackbox" is the default: without an instrumented worker there is no
#: coverage to go by, and anomalies and RX shapes carry the loop. "coverage"
#: turns the loop into a coverage-guided one. "control" fuzzes the control
#: plane: its mutators are port settings and operation sequences, and what a
#: packet looks like on the wire does not count.
STRATEGY_WEIGHTS = {
    "blackbox": None,
    "coverage": (3.0, 1.0, 0.25),
    "control": (1.0, 3.0, 0.0),
}


@dataclass
class CampaignConfig:
    """Everything the loop needs to know, apart from the ports themselves."""

    name: str = "campaign"
    group: str = ""                # link group in the inventory
    mode: str = "sync"             # "sync" | "batch"
    batch_size: int = 16           # cases per batch in batch mode
    duration_s: float = 600.0      # 0 = no time limit
    max_cases: int = 0             # 0 = no limit
    max_findings: int = 0          # 0 = no limit
    seed: int = 1
    seeds: list = field(default_factory=list)      # case files or directories
    strategy: str = "blackbox"     # "blackbox" | "coverage" | "control"
    stop_on_finding: bool = False
    profile: str | None = None     # mutator profile name; None = from the PMD
    # extras beyond the documented fields
    rx_window_us: int = 200_000    # receive window per case / batch
    minimize: bool = True          # shrink confirmed findings
    replay_on_fault: bool = True   # replay a crashing case after recovery
    progress_every: int = 100      # cases between progress lines
    max_consecutive_faults: int = 10  # give up when this many cases in a row fault

    def validate(self) -> list:
        """Return a list of problems; empty when the configuration is usable."""
        problems = []
        if self.mode not in MODES:
            problems.append(f"mode must be one of {MODES}, not {self.mode!r}")
        if self.strategy not in STRATEGIES:
            problems.append(f"strategy must be one of {STRATEGIES}, not {self.strategy!r}")
        if not self.group:
            problems.append("group is required")
        if self.batch_size < 1:
            problems.append("batch_size must be at least 1")
        if self.duration_s < 0 or self.max_cases < 0 or self.max_findings < 0:
            problems.append("limits must not be negative")
        if self.progress_every < 1:
            problems.append("progress_every must be at least 1")
        if self.max_consecutive_faults < 1:
            problems.append("max_consecutive_faults must be at least 1")
        return problems

    def to_dict(self) -> dict:
        return {f.name: getattr(self, f.name) for f in fields(self)}


def config_from_dict(d: dict) -> tuple:
    """Build a configuration from a mapping; returns (config, unknown keys)."""
    known = {f.name for f in fields(CampaignConfig)}
    d = dict(d or {})
    if isinstance(d.get("campaign"), dict):
        d = dict(d["campaign"])
    unknown = sorted(set(d) - known)
    kwargs = {}
    for name in known:
        if name in d:
            value = d[name]
            if name in ("duration_s",):
                value = float(value)
            elif name in ("seed", "batch_size", "max_cases", "max_findings",
                          "rx_window_us", "progress_every", "max_consecutive_faults"):
                value = int(value)
            elif name in ("stop_on_finding", "minimize", "replay_on_fault"):
                value = bool(value)
            elif name == "seeds" and isinstance(value, str):
                value = [value]
            kwargs[name] = value
    return CampaignConfig(**kwargs), unknown


def load_campaign(path) -> CampaignConfig:
    """Read a campaign file (YAML when PyYAML is installed, else JSON)."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError:
            raise RuntimeError(
                f"{path} is not JSON and PyYAML is not installed") from None
        data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping at the top level")
    config, unknown = config_from_dict(data)
    if unknown:
        raise ValueError(f"{path}: unknown keys: {', '.join(unknown)}")
    problems = config.validate()
    if problems:
        raise ValueError(f"{path}: " + "; ".join(problems))
    return config
