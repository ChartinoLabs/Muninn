"""Parse IOS-XR show mpls traffic-eng tunnels."""

import re
from typing import ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


class Tunnel(TypedDict, total=False):
    """Local head-end state and configured constraints."""

    destination: str
    signalled_name: str
    admin: str
    oper: str
    path: str
    signalling: str
    options: dict[str, str]
    bandwidth_kbps: int
    class_type: str
    setup_priority: int
    hold_priority: int
    affinity: str
    autoroute: str
    lockdown: str
    fast_reroute: str
    protection_desired: str
    path_protection: str
    metric_type: str
    hop_limit: str
    cost_limit: str
    auto_bw: str
    soft_preemption: str
    bfd: str
    forwarding_adjacency: str


class RemoteTunnel(TypedDict):
    """State of each simultaneous LSP for this tunnel."""

    signalling: list[str]


class ShowMplsTrafficEngTunnelsResult(TypedDict, total=False):
    """Heads by interface and remote sessions by source, destination and tunnel ID."""

    heads: dict[str, Tunnel]
    remote: dict[str, dict[str, dict[str, RemoteTunnel]]]


_STATUS = re.compile(
    r"Admin:\s*(.+?)\s+Oper:\s*(.+?)\s+Path:\s*(.+?)\s+Signalling:\s*(.+)"
)
_BW = re.compile(
    r"Bandwidth:\s+(\d+) kbps \((\w+)\) Priority:\s+(\d+)\s+(\d+) Affinity:\s+(\S+)"
)
_OPTION = re.compile(r"path option (\d+),\s+type (.+?)(?:\s+\(Basis for Setup.*)?$")


def _parse_line(tunnel: Tunnel, line: str) -> None:
    if m := _STATUS.fullmatch(line):
        tunnel["admin"], tunnel["oper"], tunnel["path"], tunnel["signalling"] = (
            m.groups()
        )
    elif m := _OPTION.fullmatch(line):
        options = tunnel.setdefault("options", {})
        # Old and reoptimized LSPs can display the same configured option.
        if options.setdefault(m[1], m[2]) != m[2]:
            msg = "Conflicting definitions for one path option preference"
            raise ValueError(msg)
    elif m := _BW.fullmatch(line):
        tunnel["bandwidth_kbps"] = int(m[1])
        tunnel["class_type"] = m[2]
        tunnel["setup_priority"] = int(m[3])
        tunnel["hold_priority"] = int(m[4])
        tunnel["affinity"] = m[5]
    elif m := re.match(r"AutoRoute:\s+(.+?)\s+LockDown:\s+(\S+)", line):
        tunnel["autoroute"], tunnel["lockdown"] = m.groups()
    elif m := re.match(r"Fast Reroute: (.+?), Protection Desired: (.+)", line):
        tunnel["fast_reroute"] = m[1]
        if m[2] != "None":
            tunnel["protection_desired"] = m[2]
    else:
        _parse_setting(tunnel, line)


def _parse_setting(tunnel: Tunnel, line: str) -> None:
    label, _, value = line.partition(":")
    value = value.strip()
    match label:
        case "Signalled-Name":
            tunnel["signalled_name"] = value
        case "Path Protection":
            tunnel["path_protection"] = value
        case "Metric Type":
            tunnel["metric_type"] = value
        case "Hop-limit":
            tunnel["hop_limit"] = value
        case "Cost-limit":
            tunnel["cost_limit"] = value
        case "Auto-bw":
            tunnel["auto_bw"] = value
        case "Soft Preemption":
            tunnel["soft_preemption"] = value
        case "BFD Fast Detection":
            tunnel["bfd"] = value
        case "Forwarding-Adjacency":
            tunnel["forwarding_adjacency"] = value


def _remote(result: ShowMplsTrafficEngTunnelsResult, block: str) -> None:
    state = re.search(r"Signaling State:\s*(\S+)", block)
    session = re.search(r"Src (\S+) Dst (\S+), Tun ID (\d+),", block)
    if state and session:
        source, destination, number = session.groups()
        result.setdefault("remote", {}).setdefault(source, {}).setdefault(
            destination, {}
        ).setdefault(number, RemoteTunnel(signalling=[]))["signalling"].append(state[1])


@register(OS.CISCO_IOSXR, r"show mpls traffic-eng tunnels (?P<tunnel>\d+)")
@register(OS.CISCO_IOSXR, "show mpls traffic-eng tunnels")
class ShowMplsTrafficEngTunnelsParser(BaseParser[ShowMplsTrafficEngTunnelsResult]):
    """Parse tunnel configuration, path options and signalling state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngTunnelsResult:
        """Return tunnel configuration, path options and signalling state."""
        result: ShowMplsTrafficEngTunnelsResult = {}
        for block in re.split(r"(?m)(?=^(?:Name:|LSP Tunnel ))", output):
            if block.startswith("LSP Tunnel "):
                _remote(result, block)
                continue
            match = re.match(r"Name:\s+(\S+)\s+Destination:\s+(\S+)", block)
            if not match:
                continue
            name, destination = match.groups()
            heads = result.setdefault("heads", {})
            if name in heads:
                msg = "Duplicate TE head interface"
                raise ValueError(msg)
            tunnel = Tunnel(destination=destination)
            for line in block.splitlines()[1:]:
                if line.strip() == "History:":
                    break
                _parse_line(tunnel, line.strip())
            heads[name] = tunnel
        if not result:
            msg = "No tunnel configuration, path options and signalling state found"
            raise ValueError(msg)
        return result
