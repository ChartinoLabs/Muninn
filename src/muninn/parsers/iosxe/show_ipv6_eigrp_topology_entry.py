"""Parse IOS-XE show ipv6 eigrp topology output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import IPV6
from muninn.parsers.iosxe._fhs import MISSING, NUMBER, present, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_ipv6_eigrp_topology import (
    AutonomousSystemNumber,
    NextHop,
)
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_eigrp_topology_entry import (
        ShowIpv6EigrpTopologyEntryResultWithNulls,
    )


class VectorMetric(TypedDict):
    """Components of a path's vector metric."""

    minimum_bandwidth_kbit: NotRequired[int]
    total_delay_microseconds: NotRequired[int]
    reliability: NotRequired[str]
    load: NotRequired[str]
    minimum_mtu: NotRequired[int]
    hop_count: NotRequired[int]
    originating_router: NotRequired[str]


class Descriptor(TypedDict):
    """Descriptor block for a next hop."""

    from_address: str
    send_flag: str
    distance: NotRequired[int]
    reported_distance: NotRequired[int]
    route_type: NotRequired[str]
    vector_metric: NotRequired[VectorMetric]


class Route(TypedDict):
    """DUAL state and path descriptors."""

    state: str
    query_origin_flag: str
    successor_count: NotRequired[int]
    feasible_distance: NotRequired[int | str]
    paths: NotRequired[dict[InterfaceName, dict[NextHop, Descriptor]]]


class AutonomousSystem(TypedDict):
    """Routes from one EIGRP topology."""

    router_id: str
    routes: dict[Prefix, Route]


class ShowIpv6EigrpTopologyEntryResult(TypedDict):
    """EIGRP topology entries by autonomous system."""

    autonomous_systems: dict[AutonomousSystemNumber, AutonomousSystem]


_COMMAND = rf"show ipv6 eigrp topology (?P<address>{IPV6}(?:/\d+)?)"
_METRICS = (
    (
        rf"Minimum bandwidth is (?:(\d+) Kbit|{MISSING}(?: Kbit)?)",
        "minimum_bandwidth_kbit",
    ),
    (
        rf"Total delay is (?:(\d+) microseconds|{MISSING}(?: microseconds)?)",
        "total_delay_microseconds",
    ),
    (r"Reliability is (\S+)", "reliability"),
    (r"Load is (\S+)", "load"),
    (rf"Minimum MTU is ({NUMBER})", "minimum_mtu"),
    (rf"Hop count is ({NUMBER})", "hop_count"),
    (r"Originating router is (\S+)", "originating_router"),
)


def _descriptor(lines: Lines, row: re.Match[str]) -> Descriptor:
    entry = Descriptor(from_address=row[3], send_flag=row[4])
    if metric := lines.take(
        rf"Composite metric is \(({NUMBER})/({NUMBER})\), route is (.+)"
    ):
        if metric[1].isdecimal():
            entry["distance"] = int(metric[1])
        if metric[2].isdecimal():
            entry["reported_distance"] = int(metric[2])
        if present(metric[3]):
            entry["route_type"] = metric[3]
    if lines.take("Vector metric:"):
        entry["vector_metric"] = _vector(lines)
    return entry


def _vector(lines: Lines) -> VectorMetric:
    vector = VectorMetric()
    for pattern, key in _METRICS:
        if field := lines.take(pattern):
            value = field[1]
            if not present(value):
                continue
            cast(dict[str, int | str], vector)[key] = (
                value
                if key in {"reliability", "load", "originating_router"}
                else int(value)
            )
    return vector


def _route(lines: Lines) -> Route:
    row = lines.expect(
        r"State is (.+?), Query origin flag is (\S+), "
        rf"({NUMBER}) Successor\(s\), FD is (.+)"
    )
    route = Route(state=row[1], query_origin_flag=row[2])
    if row[3].isdecimal():
        route["successor_count"] = int(row[3])
    if present(row[4]):
        route["feasible_distance"] = int(row[4]) if row[4].isdecimal() else row[4]
    if lines.take("Descriptor Blocks:"):
        route["paths"] = {}
        while path := lines.take(
            rf"({IPV6}) \(({INTERFACE_NAME})\), from ({IPV6}), Send flag is (\S+)"
        ):
            name = canonical_interface_name(path[2], os=OS.CISCO_IOSXE)
            add(
                route["paths"].setdefault(name, {}),
                path[1],
                _descriptor(lines, path),
                path[0],
            )
    return route


@register(OS.CISCO_IOSXE, _COMMAND, doc_template="show ipv6 eigrp topology <address>")
class ShowIpv6EigrpTopologyEntryParser(
    BaseParser[
        ShowIpv6EigrpTopologyEntryResult, "ShowIpv6EigrpTopologyEntryResultWithNulls"
    ]
):
    """Parse show ipv6 eigrp topology."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.EIGRP, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6EigrpTopologyEntryResult:
        """Read the CLI output."""
        lines = report_lines(output, _COMMAND)
        result = ShowIpv6EigrpTopologyEntryResult(autonomous_systems={})
        while lines.next_line:
            row = lines.expect(
                rf"EIGRP-IPv6 Topology Entry for AS\(([\d.]+)\)/"
                rf"ID\(({IPV4_ADDRESS})\) for ({IPV6}/\d+)"
            )
            system = result["autonomous_systems"].setdefault(
                row[1], AutonomousSystem(router_id=row[2], routes={})
            )
            if row[2] != system["router_id"]:
                raise ValueError(f"Conflicting router ID: {row[0]}")
            add(system["routes"], row[3], _route(lines), row[0])
        return result
