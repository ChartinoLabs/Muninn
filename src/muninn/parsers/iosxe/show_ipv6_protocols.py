"""Parse IOS-XE 'show ipv6 protocols' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._ipv6_routing import (
    Redistribution,
    interfaces,
    redistribution,
    sections,
    settings,
)
from muninn.parsers.iosxe._routing import NUMBER, add, blocks, lines, present
from muninn.parsers.iosxe.show_ip_protocols import RoutingProtocol
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AreaId, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_protocols import ShowIpv6ProtocolsResultWithNulls

TopologyId = Annotated[str, SchemaDoc("EIGRP topology ID.")]
MetricWeight = Annotated[str, SchemaDoc("Metric weight name, such as K1.")]


class Topology(TypedDict):
    """EIGRP topology settings and route counters."""

    name: str
    active_timer_minutes: NotRequired[int]
    internal_distance: NotRequired[int]
    external_distance: NotRequired[int]
    maximum_path: NotRequired[int]
    maximum_hopcount: NotRequired[int]
    maximum_metric_variance: NotRequired[int]
    total_prefix_count: NotRequired[int]
    total_redist_count: NotRequired[int]


class AreaCounts(TypedDict):
    """Number of areas by OSPF area type."""

    normal: NotRequired[int]
    stub: NotRequired[int]
    nssa: NotRequired[int]


class NeighborPolicy(TypedDict):
    """Filters, weight and route maps applied to one BGP neighbor."""

    filter_in: NotRequired[str]
    filter_out: NotRequired[str]
    weight: NotRequired[int]
    route_map_in: NotRequired[str]
    route_map_out: NotRequired[str]


class ProtocolEntry(TypedDict):
    """One IPv6 routing protocol and its optional settings."""

    protocol: str
    instance: NotRequired[str]
    router_id: NotRequired[str]
    area_border_router: NotRequired[bool]
    as_boundary_router: NotRequired[bool]
    number_of_areas: NotRequired[AreaCounts]
    area_interfaces: NotRequired[dict[AreaId, list[str]]]
    interfaces: NotRequired[list[str]]
    passive_interfaces: NotRequired[list[str]]
    redistribution: NotRequired[dict[RoutingProtocol, Redistribution]]
    igp_synchronization: NotRequired[str]
    neighbors: NotRequired[list[str]]
    neighbor_policies: NotRequired[dict[NeighborAddress, NeighborPolicy]]
    virtual_router: NotRequired[str]
    autonomous_system: NotRequired[str]
    metric_weights: NotRequired[dict[MetricWeight, int]]
    metric_rib_scale: NotRequired[int]
    metric_version: NotRequired[str]
    soft_sia: NotRequired[str]
    nsf_aware_route_hold_timer: NotRequired[int]
    nsf: NotRequired[str]
    nsf_signal_timer_seconds: NotRequired[int]
    nsf_converge_timer_seconds: NotRequired[int]
    topologies: NotRequired[dict[TopologyId, Topology]]


class ShowIpv6ProtocolsResult(TypedDict):
    """IPv6 routing protocols by printed protocol and process identifier."""

    protocols: dict[RoutingProtocol, ProtocolEntry]


_HEADER = re.compile(r'IPv6 Routing Protocol is "([^"]+)"')
_EIGRP = re.compile(
    r"EIGRP-IPv6 (?:VR\((\S+)\) Address-Family )?Protocol for AS\((\S+)\)"
)
_ROUTER_ROLES = {
    "Area border router": ("area_border_router",),
    "Autonomous system boundary router": ("as_boundary_router",),
    "Area border and autonomous system boundary router": (
        "area_border_router",
        "as_boundary_router",
    ),
}
_SETTINGS = (
    re.compile(rf"(?:Router ID|Router-ID:) (?P<router_id>{IPV4_ADDRESS})"),
    re.compile(rf"Metric rib-scale (?P<metric_rib_scale>{NUMBER})"),
    re.compile(r"Metric version (?P<metric_version>\S+)"),
    re.compile(r"Soft SIA (?P<soft_sia>.+)"),
    re.compile(
        rf"NSF-aware route hold timer is (?P<nsf_aware_route_hold_timer>{NUMBER})"
    ),
    re.compile(r"EIGRP NSF (?P<nsf>\S+)"),
    re.compile(rf"NSF signal timer is (?P<nsf_signal_timer_seconds>{NUMBER})s"),
    re.compile(rf"NSF converge timer is (?P<nsf_converge_timer_seconds>{NUMBER})s"),
    re.compile(r"IGP synchronization is (?P<igp_synchronization>.+)"),
)
_TOPOLOGY = (
    re.compile(rf"Active Timer: (?P<active_timer_minutes>{NUMBER}) min"),
    re.compile(
        rf"Distance: internal (?P<internal_distance>{NUMBER})"
        rf" external (?P<external_distance>{NUMBER})"
    ),
    re.compile(rf"Maximum path: (?P<maximum_path>{NUMBER})"),
    re.compile(rf"Maximum hopcount (?P<maximum_hopcount>{NUMBER})"),
    re.compile(rf"Maximum metric variance (?P<maximum_metric_variance>{NUMBER})"),
    re.compile(rf"Total Prefix Count: (?P<total_prefix_count>{NUMBER})"),
    re.compile(rf"Total Redist Count: (?P<total_redist_count>{NUMBER})"),
)


def _weights(line: str) -> dict[str, int]:
    weights: dict[str, int] = {}
    for item in re.split(r",?\s+", line.removeprefix("Metric weight ")):
        match = re.fullmatch(rf"(K\d+)=({NUMBER})", item)
        if not match:
            raise ValueError(f"Invalid metric weights: {line}")
        if present(match[2]):
            add(weights, match[1], int(match[2]), line)
    return weights


def _policy(values: list[str], row: str) -> NeighborPolicy:
    filter_in, filter_out, weight, map_in, map_out = values
    if any(" " in value for value in values):
        raise ValueError(f"Invalid neighbor: {row}")
    policy = NeighborPolicy()
    if present(filter_in):
        policy["filter_in"] = filter_in
    if present(filter_out):
        policy["filter_out"] = filter_out
    if present(weight):
        policy["weight"] = int(weight)
    if present(map_in):
        policy["route_map_in"] = map_in
    if present(map_out):
        policy["route_map_out"] = map_out
    return policy


def _neighbors(rows: list[str]) -> tuple[list[str], dict[str, NeighborPolicy]]:
    """Place each value under its heading, since any column can be blank."""
    heading = "Address FiltIn FiltOut Weight RoutemapIn RoutemapOut"
    if not rows or " ".join(rows[0].split()) != heading:
        raise ValueError(f"Invalid neighbor heading: {rows[:1]}")
    starts = [match.start() for match in re.finditer(r"\S+", rows[0])]
    neighbors: list[str] = []
    policies: dict[str, NeighborPolicy] = {}
    for row in rows[1:]:
        address, *values = cells(row, starts)
        if not re.fullmatch(rf"{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:]+", address):
            raise ValueError(f"Invalid neighbor: {row}")
        neighbors.append(address)
        if policy := _policy(values, row):
            add(policies, address, policy, row)
    return neighbors, policies


def _section(line: str, rows: list[str], fields: dict[str, object]) -> None:
    if line == "Interfaces:":
        names, passive = interfaces(rows)
        add(fields, "interfaces", names, line)
        if passive:
            add(fields, "passive_interfaces", passive, line)
    elif line == "Redistribution:":
        add(fields, "redistribution", redistribution(rows), line)
    elif line == "Neighbor(s):":
        neighbors, policies = _neighbors(rows)
        add(fields, "neighbors", neighbors, line)
        if policies:
            add(fields, "neighbor_policies", policies, line)
    elif line != "Distance:" or rows:
        raise ValueError(f"Invalid protocol section: {line} {rows}")


def _setting(line: str, fields: dict[str, object]) -> None:
    if roles := _ROUTER_ROLES.get(line):
        for role in roles:
            add(fields, role, True, line)
    elif match := re.fullmatch(
        rf"Number of areas: ({NUMBER}) normal, ({NUMBER}) stub, ({NUMBER}) nssa", line
    ):
        counts = AreaCounts()
        if present(match[1]):
            counts["normal"] = int(match[1])
        if present(match[2]):
            counts["stub"] = int(match[2])
        if present(match[3]):
            counts["nssa"] = int(match[3])
        add(fields, "number_of_areas", counts, line)
    elif match := _EIGRP.fullmatch(line):
        if match[1]:
            add(fields, "virtual_router", match[1], line)
        add(fields, "autonomous_system", match[2], line)
    elif line.startswith("Metric weight "):
        add(fields, "metric_weights", _weights(line), line)
    else:
        _read_fields(line, fields, _SETTINGS)


def _read_fields(
    line: str, fields: dict[str, object], patterns: tuple[re.Pattern[str], ...]
) -> None:
    text = (
        "metric_version",
        "soft_sia",
        "nsf",
        "igp_synchronization",
        "router_id",
    )
    for key, value in settings(line, patterns, text=text).items():
        add(fields, key, value, line)


def _protocol(key: str, body: list[str]) -> ProtocolEntry:
    protocol, _, instance = key.partition(" ")
    fields: dict[str, object] = {"protocol": protocol}
    if instance:
        fields["instance"] = instance
    areas: dict[str, list[str]] = {}
    topologies: dict[str, dict[str, object]] = {}
    topology = None
    for line, rows in sections(body):
        if match := re.fullmatch(r"Interfaces \(Area (\S+)\):", line):
            names, passive = interfaces(rows)
            add(areas, match[1], names, line)
            if passive:
                raise ValueError(f"Unexpected passive interface: {rows}")
        elif rows or line.endswith(":"):
            _section(line, rows, fields)
        elif match := re.fullmatch(r"Topology\s+: (\S+) \((.+)\)", line):
            topology = {"name": match[2]}
            add(topologies, match[1], topology, line)
        elif topology is not None:
            _read_fields(line, topology, _TOPOLOGY)
        else:
            _setting(line, fields)
    if areas:
        fields["area_interfaces"] = areas
    if topologies:
        fields["topologies"] = topologies
    return cast(ProtocolEntry, fields)


@register(OS.CISCO_IOSXE, "show ipv6 protocols")
class ShowIpv6ProtocolsParser(
    BaseParser[ShowIpv6ProtocolsResult, "ShowIpv6ProtocolsResultWithNulls"]
):
    """Parse 'show ipv6 protocols' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6ProtocolsResult:
        """Keep named processes and separate EIGRP topologies distinct."""
        protocols: dict[str, ProtocolEntry] = {}
        for match, body in blocks(lines(output), _HEADER):
            add(protocols, match[1], _protocol(match[1], body), match[0])
        return {"protocols": protocols}
