"""Filtered IOS XR IPv4 RIB views."""

import re
from typing import ClassVar, TypedDict, cast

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
from muninn.tags import ParserTag

_ROUTE = route_line_re(IPV4_ADDRESS)


class BgpPath(TypedDict, total=False):
    """BGP path attributes."""

    distance: int
    metric: int


BgpRoutes = dict[str, dict[str, dict[str, dict[str, BgpPath]]]]


@register(OS.CISCO_IOSXR, "show route vrf all ipv4 bgp")
class ShowRouteVrfAllIpv4BgpParser(BaseParser[BgpRoutes]):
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

    interfaces: list[str]


@register(OS.CISCO_IOSXR, "show route vrf default ipv4 connected")
class ShowRouteVrfDefaultIpv4ConnectedParser(BaseParser[dict[str, ConnectedRoute]]):
    """Connected routes by prefix."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> dict[str, ConnectedRoute]:
        """Collect all attached interfaces."""
        data = cast(ShowRouteResult, parse_route_table(output, _ROUTE))
        return {
            prefix: {
                "interfaces": [
                    hop["interface"] for hop in route["next_hops"] if "interface" in hop
                ]
            }
            for prefix, route in data["routes"].items()
        }


class RouteCounts(TypedDict):
    """Route source counters."""

    routes: int
    backup: int
    deleted: int
    memory_bytes: int


@register(OS.CISCO_IOSXR, "show route vrf default ipv4 summary")
class ShowRouteVrfDefaultIpv4SummaryParser(BaseParser[dict[str, RouteCounts]]):
    """Summarize each source including multi-word source names."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> dict[str, RouteCounts]:
        """Parse the per-source counters."""
        result: dict[str, RouteCounts] = {}
        for line in output.splitlines():
            if m := re.fullmatch(
                r"(.+?)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", line.strip()
            ):
                result[m[1]] = {
                    "routes": int(m[2]),
                    "backup": int(m[3]),
                    "deleted": int(m[4]),
                    "memory_bytes": int(m[5]),
                }
        if not result:
            raise ValueError("No route sources")
        return result


class StaticLookup(TypedDict):
    """Active target addresses in one recursive lookup table."""

    next_hops: list[str]


class StaticRoute(TypedDict, total=False):
    """Active recursive and directly connected targets, without transient ages."""

    lookups: dict[str, StaticLookup]
    interfaces: list[str]
    distance: int


@register(OS.CISCO_IOSXR, r"show route vrf (?P<vrf>\S+) ipv4 static")
class ShowRouteVrfIpv4StaticParser(BaseParser[dict[str, StaticRoute]]):
    """Parse active static targets within a VRF."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> dict[str, StaticRoute]:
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
