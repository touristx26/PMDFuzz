"""Inventory: which hosts, ports and link groups the console knows about.

The file is YAML when PyYAML is installed and the name ends in ``.yaml`` /
``.yml``, otherwise JSON::

    hosts:
      A:
        addr: 10.0.0.1
        user: root
        builds:
          rel: /opt/pmdfuzz/builds/rel/pmdfuzz-worker
      B:
        addr: 10.0.0.2
    ports:
      A0: {host: A, bdf: "0000:3b:00.0"}
      B0: {host: B, bdf: "0000:3b:00.0", build: rel}
    groups:
      g0: {ports: [A0, B0], mode: pair}

``PMDFUZZ_INVENTORY`` names the default file. An example lives in
``pmdfuzz/agent/examples/inventory.yaml``.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field

from .client import OpenRequest

ENV_VAR = "PMDFUZZ_INVENTORY"
MODES = ("pair", "fanout", "loop", "txonly")


def _load_text(text: str, origin: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError as json_error:
        try:
            import yaml
        except ImportError:
            raise ValueError(
                f"{origin} is not JSON and PyYAML is not installed "
                f"(pip install PyYAML, or use a .json inventory)") from json_error
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValueError(f"{origin}: {exc}") from exc


@dataclass
class HostSpec:
    """A machine that runs a supervisor."""

    name: str
    addr: str
    port: int = 5199
    user: str = "root"
    ssh_opts: list[str] = field(default_factory=list)
    supervisor: str = "/opt/pmdfuzz/bin/pmdfuzz-supervisor"
    builds: dict[str, str] = field(default_factory=lambda: {
        "rel": "/opt/pmdfuzz/builds/rel/pmdfuzz-worker"})

    @property
    def ssh_target(self) -> str:
        return f"{self.user}@{self.addr}" if self.user else self.addr

    def build_path(self, build_id: str) -> str:
        return self.builds.get(build_id, "")

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PortSpec:
    """One DPDK port on a host, and how to open a worker for it."""

    name: str
    host: str
    bdf: str
    build: str = "rel"
    flags: int = 0
    watchdog_ms: int = 30000
    lcore: int = 0
    eal_extra: str = ""
    open: OpenRequest | None = None

    def __post_init__(self) -> None:
        if self.open is None:
            self.open = self.derived_open()
        elif isinstance(self.open, dict):
            self.open = OpenRequest(**self.open)
        if not self.open.port_bdf:
            self.open.port_bdf = self.bdf
        if not self.open.build_id:
            self.open.build_id = self.build

    def derived_open(self) -> OpenRequest:
        return OpenRequest(flags=self.flags, watchdog_ms=self.watchdog_ms,
                           lcore=self.lcore, port_bdf=self.bdf,
                           build_id=self.build, eal_extra=self.eal_extra)

    def to_dict(self) -> dict:
        d = {"host": self.host, "bdf": self.bdf, "build": self.build,
             "flags": self.flags, "watchdog_ms": self.watchdog_ms,
             "lcore": self.lcore, "eal_extra": self.eal_extra}
        if self.open != self.derived_open():
            d["open"] = asdict(self.open)
        return d


@dataclass
class GroupSpec:
    """Ports that share a layer-2 path (a cable, a loopback plug, a switch).

    ``pair``: two ports, one sends and the other receives. ``fanout``: one
    sends, every other port receives. ``loop``: a single port that receives
    what it sends. ``txonly``: a single port with nothing to receive from;
    only the send path is exercised.
    """

    name: str
    ports: list[str] = field(default_factory=list)
    mode: str = "pair"      # pair | fanout | loop | txonly

    def to_dict(self) -> dict:
        return {"ports": list(self.ports), "mode": self.mode}


class Inventory:
    def __init__(self, hosts=None, ports=None, groups=None):
        self.hosts: dict[str, HostSpec] = dict(hosts or {})
        self.ports: dict[str, PortSpec] = dict(ports or {})
        self.groups: dict[str, GroupSpec] = dict(groups or {})

    # -- loading and saving ---------------------------------------------------

    @classmethod
    def load(cls, path: str | None = None) -> "Inventory":
        path = path or os.environ.get(ENV_VAR)
        if not path:
            raise FileNotFoundError(
                f"no inventory: pass a path or set {ENV_VAR}")
        with open(path, encoding="utf-8") as fh:
            return cls.from_text(fh.read(), origin=str(path))

    @classmethod
    def from_text(cls, text: str, origin: str = "<text>") -> "Inventory":
        data = _load_text(text, origin)
        if not isinstance(data, dict):
            raise ValueError(f"{origin}: inventory must be a mapping")
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict) -> "Inventory":
        hosts = {}
        for name, spec in (data.get("hosts") or {}).items():
            spec = dict(spec or {})
            spec.setdefault("name", name)
            hosts[name] = HostSpec(**spec)
        ports = {}
        for name, spec in (data.get("ports") or {}).items():
            spec = dict(spec or {})
            spec.setdefault("name", name)
            ports[name] = PortSpec(**spec)
        groups = {}
        raw_groups = data.get("groups") or {}
        if isinstance(raw_groups, list):
            raw_groups = {g.get("name", f"g{i}"): g for i, g in enumerate(raw_groups)}
        for name, spec in raw_groups.items():
            spec = dict(spec or {})
            spec.setdefault("name", name)
            spec["ports"] = list(spec.get("ports") or [])
            groups[name] = GroupSpec(**spec)
        return cls(hosts, ports, groups)

    def to_dict(self) -> dict:
        return {
            "hosts": {n: h.to_dict() for n, h in self.hosts.items()},
            "ports": {n: p.to_dict() for n, p in self.ports.items()},
            "groups": {n: g.to_dict() for n, g in self.groups.items()},
        }

    def save(self, path: str) -> None:
        if str(path).endswith((".yaml", ".yml")):
            try:
                import yaml
            except ImportError:
                raise RuntimeError(
                    "YAML output needs PyYAML; save as .json instead") from None
            text = yaml.safe_dump(self.to_dict(), sort_keys=True, allow_unicode=True)
        else:
            text = json.dumps(self.to_dict(), indent=2, sort_keys=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    # -- lookups --------------------------------------------------------------

    def port(self, name: str) -> PortSpec:
        try:
            return self.ports[name]
        except KeyError:
            raise KeyError(f"unknown port {name!r}; known: {sorted(self.ports)}") from None

    def host_of(self, port_name: str) -> HostSpec:
        host = self.port(port_name).host
        try:
            return self.hosts[host]
        except KeyError:
            raise KeyError(
                f"port {port_name!r} names unknown host {host!r}") from None

    def group(self, name: str) -> GroupSpec:
        try:
            return self.groups[name]
        except KeyError:
            raise KeyError(f"unknown group {name!r}; known: {sorted(self.groups)}") from None

    def validate(self) -> list[str]:
        """Human-readable problems; empty when the inventory is consistent."""
        problems = []
        for name, port in self.ports.items():
            if port.host not in self.hosts:
                problems.append(f"port {name}: unknown host {port.host!r}")
            if port.build not in self.hosts.get(port.host, HostSpec("", "")).builds:
                problems.append(
                    f"port {name}: host {port.host!r} has no build {port.build!r}")
        for name, group in self.groups.items():
            if group.mode not in MODES:
                problems.append(f"group {name}: unknown mode {group.mode!r}")
            for p in group.ports:
                if p not in self.ports:
                    problems.append(f"group {name}: unknown port {p!r}")
            if group.mode == "pair" and len(group.ports) != 2:
                problems.append(f"group {name}: mode pair needs exactly two ports")
            if group.mode == "loop" and len(group.ports) != 1:
                problems.append(f"group {name}: mode loop needs exactly one port")
            if group.mode == "txonly" and len(group.ports) != 1:
                problems.append(f"group {name}: mode txonly needs exactly one port")
        return problems
