"""Filtered IOS XR IPv4 RIB views."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._show_route_common import (
    ShowRouteResult,
    ShowRouteVrfAllResult,
    parse_route_table,
    route_line_re,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_route_ipv4_filtered import (
        ShowRouteVrfAllIpv4BgpResultWithNulls,
        ShowRouteVrfDefaultIpv4ConnectedResultWithNulls,
        ShowRouteVrfDefaultIpv4SummaryResultWithNulls,
        ShowRouteVrfIpv4StaticResultWithNulls,
    )

LookupVrf = Annotated[
    str, SchemaDoc("Next-hop VRF name or the destination VRF name when omitted.")
]
NextHopAddress = Annotated[str, SchemaDoc("Next-hop address.")]
RouteSource = Annotated[
    str,
    SchemaDoc(
        "Route source including any process name or number, or `Total` for all sources."
    ),
]
StaticVrf = Annotated[
    str, SchemaDoc("Next-hop VRF name or `<local>` when no lookup VRF is shown.")
]

_ROUTE = route_line_re(IPV4_ADDRESS)


class BgpPath(TypedDict, total=False):
    """BGP path attributes."""

    distance: int
    metric: int


BgpRoutes = dict[VrfName, dict[Prefix, dict[LookupVrf, dict[NextHopAddress, BgpPath]]]]


@register(OS.CISCO_IOSXR, "show route vrf all ipv4 bgp")
class ShowRouteVrfAllIpv4BgpParser(
    BaseParser[BgpRoutes, "ShowRouteVrfAllIpv4BgpResultWithNulls"]
):
    """Scope recursive BGP paths by destination VRF, prefix, lookup VRF and hop."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> BgpRoutes:
        """Retain multipath BGP routes."""
        data = cast(
            ShowRouteVrfAllResult, parse_route_table(output, _ROUTE, vrf_all=True)
        )
        result: BgpRoutes = {}
        for vrf, table in data["vrfs"].items():
            for prefix, route in table["routes"].items():
                paths = result.setdefault(vrf, {}).setdefault(prefix, {})
                for hop in route["next_hops"]:
                    if hop["is_backup"]:
                        continue
                    if "next_hop" in hop and "distance" in hop and "metric" in hop:
                        group = paths.setdefault(hop.get("nexthop_vrf", vrf), {})
                        # One recursive target can resolve through several links.
                        # Retain only attributes shared by every active path.
                        item = group.setdefault(
                            hop["next_hop"],
                            {
                                "distance": hop["distance"],
                                "metric": hop["metric"],
                            },
                        )
                        if item.get("distance") != hop["distance"]:
                            item.pop("distance", None)
                        if item.get("metric") != hop["metric"]:
                            item.pop("metric", None)
        if not result:
            raise ValueError("No BGP routes")
        return result


class ConnectedRoute(TypedDict):
    """Attachments to one connected network."""

    interfaces: NotRequired[list[str]]


@register(OS.CISCO_IOSXR, "show route vrf default ipv4 connected")
class ShowRouteVrfDefaultIpv4ConnectedParser(
    BaseParser[
        dict[Prefix, ConnectedRoute], "ShowRouteVrfDefaultIpv4ConnectedResultWithNulls"
    ]
):
    """Connected routes by prefix."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> dict[Prefix, ConnectedRoute]:
        """Collect all attached interfaces."""
        data = cast(ShowRouteResult, parse_route_table(output, _ROUTE))
        result: dict[str, ConnectedRoute] = {}
        for prefix, route in data["routes"].items():
            links = [
                hop["interface"] for hop in route["next_hops"] if "interface" in hop
            ]
            result[prefix] = {"interfaces": links} if links else {}
        return result


class RouteCounts(TypedDict):
    """Route source counters."""

    routes: int
    backup: int
    deleted: int
    memory_bytes: int


@register(
    OS.CISCO_IOSXR,
    r"show route(?: vrf (?P<vrf>(?!all )\S+))?(?: (?P<family>ipv4|ipv6)"
    r"(?: (?P<safi>unicast|multicast))?)? summary",
    doc_template="show route [vrf <vrf>] [<family> [<safi>]] summary",
)
class ShowRouteVrfDefaultIpv4SummaryParser(
    BaseParser[
        dict[RouteSource, RouteCounts], "ShowRouteVrfDefaultIpv4SummaryResultWithNulls"
    ]
):
    """Summarize each source including multi-word source names."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> dict[RouteSource, RouteCounts]:
        """Parse the per-source counters."""
        return parse_route_counts(output)


def parse_route_counts(
    output: str, *, multi_table: bool = False
) -> dict[RouteSource, RouteCounts]:
    """Read source names from the left and four numeric columns from the right."""
    result: dict[str, RouteCounts] = {}
    for line in output.splitlines():
        line = line.strip()
        fields = line.rsplit(None, 4)
        # In padded tables a numeric process ID can mask a missing counter.
        padded = multi_table and re.match(r"\S+(?: \S+)?\s{2,}\d+\s+\d+\s+\d+\b", line)
        if padded:
            source, counters = re.split(r"\s{2,}", line, maxsplit=1)
            fields = [source, *counters.split()]
        if len(fields) != 5 or not all(value.isdecimal() for value in fields[1:]):
            if padded:
                raise ValueError(f"Malformed route counters: {line}")
            continue
        source, routes, backup, deleted, memory = fields
        if multi_table and (source in result or "Total" in result):
            raise ValueError(f"Unexpected route source: {source}")
        result[source] = {
            "routes": int(routes),
            "backup": int(backup),
            "deleted": int(deleted),
            "memory_bytes": int(memory),
        }
    if not result or (multi_table and "Total" not in result):
        raise ValueError("No complete route source table")
    return result


class StaticLookup(TypedDict):
    """Active target addresses in one recursive lookup table."""

    next_hops: list[str]


class StaticRoute(TypedDict, total=False):
    """Active recursive and directly connected targets, without transient ages."""

    lookups: dict[StaticVrf, StaticLookup]
    interfaces: list[str]
    distance: int


@register(OS.CISCO_IOSXR, r"show route vrf (?P<vrf>\S+) ipv4 static")
class ShowRouteVrfIpv4StaticParser(
    BaseParser[dict[Prefix, StaticRoute], "ShowRouteVrfIpv4StaticResultWithNulls"]
):
    """Parse active static targets within a VRF."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> dict[Prefix, StaticRoute]:
        """Group equal-cost targets by prefix and lookup VRF."""
        data = cast(ShowRouteResult, parse_route_table(output, _ROUTE))
        result: dict[str, StaticRoute] = {}
        for prefix, route in data["routes"].items():
            active = [h for h in route["next_hops"] if not h["is_backup"]]
            if not active:
                continue
            item: StaticRoute = {}
            distances = {h.get("distance") for h in active}
            if len(distances) == 1 and "distance" in active[0]:
                item["distance"] = active[0]["distance"]
            links = sorted({h["interface"] for h in active if "interface" in h})
            if links:
                item["interfaces"] = links
            for hop in active:
                if "next_hop" in hop:
                    group = item.setdefault("lookups", {}).setdefault(
                        hop.get("nexthop_vrf", "<local>"), {"next_hops": []}
                    )["next_hops"]
                    if hop["next_hop"] not in group:
                        group.append(hop["next_hop"])
            result[prefix] = item
        if not result:
            raise ValueError("No active static routes")
        return result
