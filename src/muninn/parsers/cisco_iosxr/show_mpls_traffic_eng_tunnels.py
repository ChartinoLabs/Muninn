"""Parse IOS-XR show mpls traffic-eng tunnels."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_traffic_eng_tunnels import (
        ShowMplsTrafficEngTunnelsResultWithNulls,
    )

PathOption = Annotated[str, SchemaDoc("Path option number.")]
TunnelName = Annotated[str, SchemaDoc("Tunnel name.")]
SourceAddress = Annotated[str, SchemaDoc("Source IP address.")]
DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]
TunnelId = Annotated[str, SchemaDoc("Tunnel ID.")]


class Tunnel(TypedDict, total=False):
    """Local head-end state and configured constraints."""

    destination: str
    signalled_name: str
    admin: str
    oper: str
    path: str
    signalling: str
    options: dict[PathOption, str]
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
    tiebreaker: str
    delay_limit: str
    delay_measurement: str
    invalidation_timeout_ms: int
    invalidation_action: str
    self_ping: str
    reoptimize_on_affinity_failure: str


class RemoteTunnel(TypedDict):
    """State of each simultaneous LSP for this tunnel."""

    signalling: list[str]


class ShowMplsTrafficEngTunnelsResult(TypedDict, total=False):
    """Heads by interface and remote sessions by source, destination and tunnel ID."""

    heads: dict[TunnelName, Tunnel]
    remote: dict[SourceAddress, dict[DestinationAddress, dict[TunnelId, RemoteTunnel]]]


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


class _MplsTrafficEngTunnelsTable:
    """Parse tunnel configuration, path options and signalling state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    _setting = staticmethod(_parse_line)

    @classmethod
    def _parse(cls, output: str) -> ShowMplsTrafficEngTunnelsResult:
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
                cls._setting(tunnel, line.strip())
            heads[name] = tunnel
        if not result:
            msg = "No tunnel configuration, path options and signalling state found"
            raise ValueError(msg)
        return result


@register(OS.CISCO_IOSXR, r"show mpls traffic-eng tunnels (?P<tunnel>\d+)")
@register(OS.CISCO_IOSXR, "show mpls traffic-eng tunnels")
class ShowMplsTrafficEngTunnelsParser(
    _MplsTrafficEngTunnelsTable,
    BaseParser[
        ShowMplsTrafficEngTunnelsResult, "ShowMplsTrafficEngTunnelsResultWithNulls"
    ],
):
    """Parse the full table."""

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngTunnelsResult:
        """Read all displayed entries."""
        return cls._parse(output)


@register(OS.CISCO_IOSXR, r"show mpls traffic-eng tunnel (?P<tunnel>\d+)")
class ShowMplsTrafficEngTunnelParser(
    _MplsTrafficEngTunnelsTable,
    BaseParser[
        ShowMplsTrafficEngTunnelsResult, "ShowMplsTrafficEngTunnelsResultWithNulls"
    ],
):
    """Read additional path-selection constraints on a numbered tunnel."""

    @staticmethod
    def _setting(tunnel: Tunnel, line: str) -> None:
        _parse_line(tunnel, line)
        label, _, raw = line.partition(":")
        value = raw.strip()
        match label:
            case "Tiebreaker":
                tunnel["tiebreaker"] = value
            case "Delay-limit":
                tunnel["delay_limit"] = value
            case "Delay-measurement":
                tunnel["delay_measurement"] = value
            case "Self-ping":
                tunnel["self_ping"] = value
            case "Reoptimization after affinity failure":
                tunnel["reoptimize_on_affinity_failure"] = value
            case "Path-invalidation timeout":
                if setting := re.match(r"(\d+) msec.*?, Action: (.+)", value):
                    tunnel["invalidation_timeout_ms"] = int(setting[1])
                    tunnel["invalidation_action"] = setting[2]

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngTunnelsResult:
        """Read the filtered output including additional detail fields."""
        return cls._parse(output)
