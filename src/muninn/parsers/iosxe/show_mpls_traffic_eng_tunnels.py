"""Parse IOS-XE show mpls traffic-eng tunnels."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import NUMBER, PLACEHOLDER, MplsLines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_traffic_eng_tunnels import (
        ShowMplsTrafficEngTunnelsResultWithNulls,
    )


TunnelName = Annotated[str, SchemaDoc("Tunnel name.")]
DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]
OptionId = Annotated[str, SchemaDoc("Path option number.")]


class PathOption(TypedDict):
    """Configured path type and setup selection."""

    type: str
    lockdown: NotRequired[bool]
    name: NotRequired[str]
    basis_for_setup: NotRequired[bool]
    path_weight: NotRequired[int]
    attribute: NotRequired[str]


class Status(TypedDict):
    """Tunnel states and path options."""

    admin: str
    oper: str
    path: str
    signalling: str
    path_options: NotRequired[dict[OptionId, PathOption]]


class Tiebreaker(TypedDict):
    """Path selection settings."""

    global_setting: NotRequired[str]
    tunnel_specific: NotRequired[str]
    effective: str


class Config(TypedDict):
    """Configured tunnel parameters."""

    bandwidth_kbps: NotRequired[int]
    pool: str
    setup_priority: NotRequired[int]
    hold_priority: NotRequired[int]
    affinity: str
    metric_type: str
    metric_source: str
    path_selection_tiebreaker: NotRequired[Tiebreaker]
    hop_limit: str
    cost_limit: str
    path_invalidation_timeout_ms: NotRequired[int]
    path_invalidation_source: str
    path_invalidation_action: str
    autoroute: str
    lockdown: str
    loadshare: NotRequired[int]
    loadshare_bracketed: NotRequired[
        Annotated[int, SchemaDoc("Value in brackets after Loadshare.")]
    ]
    loadshare_type: str
    autoroute_destination: NotRequired[str]
    auto_bw: NotRequired[str]
    attribute_set: NotRequired[str]
    fast_reroute: NotRequired[str]
    node_protection: NotRequired[str]
    bandwidth_protection: NotRequired[str]
    fault_oam: NotRequired[str]
    wrap_protection: NotRequired[str]
    wrap_capable: NotRequired[str]


class ActivePathOption(TypedDict):
    """Active option and forwarding parameters."""

    type: str
    path_option: str
    state: str
    bandwidth_override: str
    lockdown: str
    verbatim: str


class Label(TypedDict):
    """Label on a tunnel interface."""

    interface: str
    label: NotRequired[str]


class Specification(TypedDict):
    """RSVP traffic or flow specification."""

    average_rate_kbits: int
    burst_bytes: int
    peak_rate_kbits: int


class PathInfo(TypedDict):
    """Path message and ordered route hops."""

    my_address: str
    explicit_route: NotRequired[list[str]]
    record_route: NotRequired[list[str]]
    tspec: Specification


class ResvInfo(TypedDict):
    """Reservation message and ordered route hops."""

    record_route: NotRequired[list[str]]
    fspec: Specification


class Rsvp(TypedDict):
    """RSVP signalling identifiers and messages."""

    source: str
    destination: str
    tunnel_id: str
    tunnel_instance: str
    path: NotRequired[PathInfo]
    resv: NotRequired[ResvInfo]


class ShortestPath(TypedDict):
    """Shortest unconstrained path when available."""

    path_weight: NotRequired[int]
    metric_type: NotRequired[str]
    explicit_route: NotRequired[list[str]]


class CurrentLsp(TypedDict):
    """Current LSP duration and selection."""

    id: str
    uptime: str
    selection: NotRequired[str]


class PriorLsp(TypedDict):
    """Previous LSP selection and removal details."""

    id: str
    path_option: NotRequired[str]
    path_option_instance: NotRequired[str]
    removal_trigger: NotRequired[str]
    last_error: NotRequired[str]


class History(TypedDict):
    """Tunnel and LSP history."""

    time_since_created: str
    time_since_path_change: NotRequired[str]
    lsp_ids_used: NotRequired[int]
    current_lsp: NotRequired[CurrentLsp]
    prior_lsp: NotRequired[PriorLsp]


class Tunnel(TypedDict):
    """P2P tunnel head or signalled LSP."""

    interface: NotRequired[str]
    status: NotRequired[Status]
    config: NotRequired[Config]
    active_path_option: NotRequired[ActivePathOption]
    node_hop_count: NotRequired[int]
    signalling: NotRequired[str]
    connection: NotRequired[str]
    in_label: NotRequired[Label]
    previous_hop: NotRequired[str]
    out_label: NotRequired[Label]
    next_hop: NotRequired[str]
    frr_out_label: NotRequired[Label]
    rsvp: NotRequired[Rsvp]
    shortest_unconstrained_path: NotRequired[ShortestPath]
    down_reason: NotRequired[str]
    history: NotRequired[History]


class ShowMplsTrafficEngTunnelsResult(TypedDict):
    """P2P tunnels and LSPs by name and destination."""

    p2p_tunnels: dict[TunnelName, dict[DestinationAddress, Tunnel]]


_HEAD = rf"Name: (.+?)\s*\(({INTERFACE_NAME})\) Destination: ({IPV4_ADDRESS})"
_TAIL = r"LSP Tunnel (.+?) is (.+?), connection is (.+)"
_OPTION = (
    r"path option (\d+), (\(LOCKDOWN\) )?type (\S+)(?: ([^\s(]+))?"
    rf"(?: \((Basis for Setup), path weight {NUMBER}\))?"
)
_LABEL = rf"\s*:\s*(?:{PLACEHOLDER}|({INTERFACE_NAME}),\s*(\S*))"
_HOP = rf"{IPV4_ADDRESS}(?:\*|\(\d+\))?"
_ROUTE = rf"{_HOP}(?:\s+{_HOP})*"


def _status(lines: MplsLines) -> Status:
    row = lines.take(r"Admin: (.+?)\s+Oper: (.+?)\s+Path: (.+?)\s+Signalling: (.+)")
    status = Status(admin=row[1], oper=row[2], path=row[3], signalling=row[4])
    while option := lines.accept(_OPTION):
        options = status.setdefault("path_options", {})
        if option[1] in options:
            raise ValueError(f"Duplicate path option: {option[0]}")
        entry = PathOption(type=option[3])
        if option[2]:
            entry["lockdown"] = True
        if option[4]:
            entry["name"] = option[4]
        if option[5]:
            entry["basis_for_setup"] = True
        if option[6]:
            entry["path_weight"] = int(option[6])
        if attribute := lines.accept(r"Path-option attribute: (.+)"):
            entry["attribute"] = attribute[1]
        options[option[1]] = entry
    return status


def _tiebreaker(lines: MplsLines) -> Tiebreaker:
    row = lines.take(r"Global: (.+?)\s+Tunnel Specific: (.+?)\s+Effective: (.+)")
    tiebreaker = Tiebreaker(effective=row[3])
    if has_value(row[1]):
        tiebreaker["global_setting"] = row[1]
    if has_value(row[2]):
        tiebreaker["tunnel_specific"] = row[2]
    return tiebreaker


def _config(lines: MplsLines) -> Config:
    bandwidth = lines.take(
        rf"Bandwidth: {NUMBER}\s+kbps \((\S+)\)\s+Priority: {NUMBER}\s+{NUMBER}"
        r"\s+Affinity: (\S+)"
    )
    metric = lines.take(r"Metric Type: (\S+) \((.+)\)")
    tiebreaker = (
        _tiebreaker(lines) if lines.accept("Path-selection Tiebreaker:") else None
    )
    hop = lines.take(r"Hop Limit: (.+)")
    cost = lines.take(r"Cost Limit: (.+)")
    timeout = lines.take(
        rf"Path-invalidation timeout: {NUMBER} msec \((.+)\), Action: (.+)"
    )
    route = lines.take(
        rf"AutoRoute: (\S+)\s+LockDown: (\S+)\s+Loadshare: {NUMBER} \[{NUMBER}\] (.+)"
    )
    entry = Config(
        pool=bandwidth[2],
        affinity=bandwidth[5],
        metric_type=metric[1],
        metric_source=metric[2],
        hop_limit=hop[1],
        cost_limit=cost[1],
        path_invalidation_source=timeout[2],
        path_invalidation_action=timeout[3],
        autoroute=route[1],
        lockdown=route[2],
        loadshare_type=route[5],
    )
    if bandwidth[1]:
        entry["bandwidth_kbps"] = int(bandwidth[1])
    if bandwidth[3]:
        entry["setup_priority"] = int(bandwidth[3])
    if bandwidth[4]:
        entry["hold_priority"] = int(bandwidth[4])
    if timeout[1]:
        entry["path_invalidation_timeout_ms"] = int(timeout[1])
    if route[3]:
        entry["loadshare"] = int(route[3])
    if route[4]:
        entry["loadshare_bracketed"] = int(route[4])
    if tiebreaker:
        entry["path_selection_tiebreaker"] = tiebreaker
    _features(lines, entry)
    return entry


def _features(lines: MplsLines, entry: Config) -> None:
    if destination := lines.accept(r"AutoRoute destination: (.+)"):
        entry["autoroute_destination"] = destination[1]
    if auto_bw := lines.accept(r"auto-bw: (.+)"):
        entry["auto_bw"] = auto_bw[1]
    if attribute := lines.accept(r"Attribute-set: (.+)"):
        entry["attribute_set"] = attribute[1]
    if frr := lines.accept(
        r"Fast Reroute: (.+?), Node Protection: (.+?), Bandwidth Protection: (.+)"
    ):
        (
            entry["fast_reroute"],
            entry["node_protection"],
            entry["bandwidth_protection"],
        ) = frr.groups()
    if fault := lines.accept(
        r"Fault-OAM: (.+?), Wrap-Protection: (.+?), Wrap-Capable: (.+)"
    ):
        entry["fault_oam"], entry["wrap_protection"], entry["wrap_capable"] = (
            fault.groups()
        )


def _active(lines: MplsLines) -> ActivePathOption:
    state = lines.take(r"State: (\S+) path option (\d+) is (.+)")
    row = lines.take(r"BandwidthOverride: (\S+)\s+LockDown: (\S+)\s+Verbatim: (.+)")
    return ActivePathOption(
        type=state[1],
        path_option=state[2],
        state=state[3],
        bandwidth_override=row[1],
        lockdown=row[2],
        verbatim=row[3],
    )


def _route(lines: MplsLines, name: str) -> list[str]:
    row = lines.accept(name + rf":\s*({_ROUTE}|{PLACEHOLDER})?")
    if not row or (row[1] and not has_value(row[1])):
        return []
    hops: list[str] = row[1].split() if row[1] else []
    while continuation := lines.accept(_ROUTE):
        hops.extend(continuation[0].split())
    return hops


def _spec(lines: MplsLines, name: str) -> Specification:
    row = lines.take(
        name + r": ave rate=(\d+) kbits, burst=(\d+) bytes, peak rate=(\d+) kbits"
    )
    return Specification(
        average_rate_kbits=int(row[1]),
        burst_bytes=int(row[2]),
        peak_rate_kbits=int(row[3]),
    )


def _rsvp(lines: MplsLines) -> Rsvp:
    row = lines.take(
        rf"Src ({IPV4_ADDRESS}), Dst ({IPV4_ADDRESS}), Tun_Id (\d+), Tun_Instance (\d+)"
    )
    rsvp = Rsvp(
        source=row[1], destination=row[2], tunnel_id=row[3], tunnel_instance=row[4]
    )
    if lines.accept("RSVP Path Info:"):
        address = lines.take(rf"My Address: ({IPV4_ADDRESS})")
        explicit = _route(lines, "Explicit Route")
        record = _route(lines, r"Record\s+Route")
        path = PathInfo(my_address=address[1], tspec=_spec(lines, "Tspec"))
        if explicit:
            path["explicit_route"] = explicit
        if record:
            path["record_route"] = record
        rsvp["path"] = path
    if lines.accept("RSVP Resv Info:"):
        record = _route(lines, r"Record\s+Route")
        resv = ResvInfo(fspec=_spec(lines, "Fspec"))
        if record:
            resv["record_route"] = record
        rsvp["resv"] = resv
    return rsvp


def _label(lines: MplsLines, name: str) -> Label | None:
    row = lines.accept(name + _LABEL)
    if not row or not row[1]:
        return None
    entry = Label(interface=canonical_interface_name(row[1], os=OS.CISCO_IOSXE))
    if has_value(row[2]):
        entry["label"] = row[2]
    return entry


def _forwarding(lines: MplsLines, tunnel: Tunnel) -> None:
    if incoming := _label(lines, "InLabel"):
        tunnel["in_label"] = incoming
    if (
        previous := lines.accept(rf"Prev Hop\s*:\s*(?:({IPV4_ADDRESS})|{PLACEHOLDER})")
    ) and previous[1]:
        tunnel["previous_hop"] = previous[1]
    if outgoing := _label(lines, "OutLabel"):
        tunnel["out_label"] = outgoing
    if (
        hop := lines.accept(rf"Next Hop\s*:\s*(?:({IPV4_ADDRESS})|{PLACEHOLDER})")
    ) and hop[1]:
        tunnel["next_hop"] = hop[1]
    if frr := _label(lines, "FRR OutLabel"):
        tunnel["frr_out_label"] = frr
    if lines.accept("RSVP Signalling Info:"):
        tunnel["rsvp"] = _rsvp(lines)


def _shortest(lines: MplsLines) -> ShortestPath:
    path = ShortestPath()
    weight = lines.take(rf"Path Weight: {NUMBER}(?: \((.+)\))?")
    if weight[1]:
        path["path_weight"] = int(weight[1])
    if weight[2]:
        path["metric_type"] = weight[2]
    if route := _route(lines, "Explicit Route"):
        path["explicit_route"] = route
    return path


def _history(lines: MplsLines) -> History:
    lines.take("Tunnel:")
    created = lines.take(r"Time since created: (.+)")
    change = lines.accept(r"Time since path change: (.+)")
    used = lines.accept(rf"Number of LSP IDs \(Tun_Instances\) used: {NUMBER}")
    history = History(time_since_created=created[1])
    if used and used[1]:
        history["lsp_ids_used"] = int(used[1])
    if change:
        history["time_since_path_change"] = change[1]
    if current := lines.accept(r"Current LSP: \[ID: (\d+)\]"):
        lsp = CurrentLsp(id=current[1], uptime=lines.take(r"Uptime: (.+)")[1])
        if selection := lines.accept(r"Selection: (.+)"):
            lsp["selection"] = selection[1]
        history["current_lsp"] = lsp
    if previous := lines.accept(r"Prior LSP: \[ID: (\d+)\]"):
        prior = PriorLsp(id=previous[1])
        option = lines.accept(rf"ID: path option (?:{PLACEHOLDER}|(\d+) \[(\d+)\])")
        if option and option[1]:
            prior["path_option"] = option[1]
            prior["path_option_instance"] = option[2]
        if trigger := lines.accept(r"Removal Trigger: (.+)"):
            prior["removal_trigger"] = trigger[1]
        if error := lines.accept(r"Last Error: (.+)"):
            prior["last_error"] = error[1]
        history["prior_lsp"] = prior
    return history


def _head(lines: MplsLines, interface: str) -> Tunnel:
    tunnel = Tunnel(interface=canonical_interface_name(interface, os=OS.CISCO_IOSXE))
    lines.take("Status:")
    tunnel["status"] = _status(lines)
    if lines.accept("Config Parameters:"):
        tunnel["config"] = _config(lines)
    if lines.accept("Active Path Option Parameters:"):
        tunnel["active_path_option"] = _active(lines)
    if (count := lines.accept(rf"Node Hop Count: {NUMBER}")) and count[1]:
        tunnel["node_hop_count"] = int(count[1])
    _forwarding(lines, tunnel)
    if lines.accept("Shortest Unconstrained Path Info:") and (path := _shortest(lines)):
        tunnel["shortest_unconstrained_path"] = path
    if reason := lines.accept(r"Reason for the tunnel being down: (.+)"):
        tunnel["down_reason"] = reason[1]
    if lines.accept("History:"):
        tunnel["history"] = _history(lines)
    return tunnel


@register(
    OS.CISCO_IOSXE,
    r"show mpls traffic-eng tunnels (?P<tunnel>\d+)",
    doc_template="show mpls traffic-eng tunnels <tunnel>",
)
@register(OS.CISCO_IOSXE, "show mpls traffic-eng tunnels")
class ShowMplsTrafficEngTunnelsParser(
    BaseParser[
        ShowMplsTrafficEngTunnelsResult, "ShowMplsTrafficEngTunnelsResultWithNulls"
    ]
):
    """Parse MPLS TE tunnel status, path options, RSVP signalling, and history."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngTunnelsResult:
        """Read MPLS TE tunnel status, path options, RSVP signalling, and history."""
        # A long name can push the parenthesized interface onto the next line.
        output = re.sub(
            rf"(?m)^(\s*Name: .+?)\r?\n[ \t]*(?=\({INTERFACE_NAME}\) Destination:)",
            r"\1 ",
            output,
        )
        lines = MplsLines(output)
        summary = lines.accept("P2P TUNNELS/LSPs:")
        result = ShowMplsTrafficEngTunnelsResult(p2p_tunnels={})
        while lines.line and lines.line != "P2MP TUNNELS:":
            if row := lines.accept(_HEAD):
                tunnel = _head(lines, row[2])
                destination = row[3]
            else:
                row = lines.take(_TAIL)
                tunnel = Tunnel(signalling=row[2], connection=row[3])
                _forwarding(lines, tunnel)
                if "rsvp" not in tunnel:
                    raise ValueError(
                        f"Missing RSVP destination: {lines.line or row[0]}"
                    )
                destination = tunnel["rsvp"]["destination"]
            destinations = result["p2p_tunnels"].setdefault(row[1], {})
            if destination in destinations:
                raise ValueError(f"Duplicate tunnel: {row[0]}")
            destinations[destination] = tunnel
        if summary:
            lines.take("P2MP TUNNELS:")
            lines.take("P2MP SUB-LSPS:")
        lines.finish()
        if not result["p2p_tunnels"]:
            raise ValueError("No MPLS TE tunnels")
        return result
