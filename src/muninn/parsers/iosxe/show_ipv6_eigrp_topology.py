"""Parse IOS-XE show ipv6 eigrp topology."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_ip_eigrp_topology import parse_routes, split_as_sections
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_eigrp_topology import (
        ShowIpv6EigrpTopologyResultWithNulls,
    )


PathInterface = Annotated[
    str, SchemaDoc("Outgoing interface name or `-` when no interface is shown.")
]
NextHop = Annotated[
    str,
    SchemaDoc(
        "Next-hop address or route origin, such as `Connected` or `+Redistributed`."
    ),
]
AutonomousSystemNumber = Annotated[str, SchemaDoc("EIGRP autonomous system number.")]


class PathMetrics(TypedDict):
    """Metrics for a next hop scoped by outgoing interface."""

    reported_distance: NotRequired[int]


class Route(TypedDict):
    """DUAL state and successor paths for one prefix."""

    code: str
    successor_count: int
    feasible_distance: NotRequired[int]
    tag: NotRequired[int]
    paths: NotRequired[dict[PathInterface, dict[NextHop, PathMetrics]]]


class AutonomousSystem(TypedDict):
    """Routes in one EIGRP autonomous system."""

    router_id: str
    routes: dict[Prefix, Route]


class ShowIpv6EigrpTopologyResult(TypedDict):
    """Fields reported by show ipv6 eigrp topology."""

    autonomous_systems: dict[AutonomousSystemNumber, AutonomousSystem]


@register(OS.CISCO_IOSXE, r"show ipv6 eigrp topology")
class ShowIpv6EigrpTopologyParser(
    BaseParser[ShowIpv6EigrpTopologyResult, "ShowIpv6EigrpTopologyResultWithNulls"]
):
    """Parse show ipv6 eigrp topology."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.EIGRP})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6EigrpTopologyResult:
        """Extract structured data from the CLI reply."""
        systems: dict[str, AutonomousSystem] = {}
        for number, router_id, section in split_as_sections(output.splitlines()):
            routes: dict[str, Route] = {}
            for prefix, raw in parse_routes(section).items():
                entry = Route(code=raw["code"], successor_count=raw["successor_count"])
                if "feasible_distance" in raw:
                    entry["feasible_distance"] = raw["feasible_distance"]
                if "tag" in raw:
                    entry["tag"] = raw["tag"]
                if raw["paths"] or not raw["successor_count"]:
                    entry["paths"] = {}
                for path in raw["paths"]:
                    interface = path.get("interface", "-")
                    metrics = PathMetrics()
                    if "reported_distance" in path:
                        metrics["reported_distance"] = path["reported_distance"]
                    entry["paths"].setdefault(interface, {})[path["next_hop"]] = metrics
                routes[prefix] = entry
            systems[str(number)] = AutonomousSystem(router_id=router_id, routes=routes)
        if not systems:
            msg = "No EIGRP IPv6 topology found"
            raise ValueError(msg)
        return {"autonomous_systems": systems}
