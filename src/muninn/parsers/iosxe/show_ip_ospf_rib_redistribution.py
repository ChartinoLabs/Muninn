"""Parser for 'show ip ospf rib redistribution' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import (
    NUMBER,
    TopologyId,
    check_key,
    processes,
    reported,
    table_rows,
    topologies,
)
from muninn.patterns import INTERFACE_NAME, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import OspfProcessId, Prefix
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_rib_redistribution import (
        ShowIpOspfRibRedistributionResultWithNulls,
    )


class RouteEntry(TypedDict):
    """Redistributed route and its source protocol."""

    type: NotRequired[int | str]
    metric: NotRequired[int]
    tag: NotRequired[int]
    source: NotRequired[str]
    interfaces: NotRequired[list[str]]


class TopologyEntry(TypedDict):
    """Redistributed routes in an OSPF topology."""

    name: str
    routes: dict[Prefix, RouteEntry]


class ProcessEntry(TypedDict):
    """OSPF redistribution by topology."""

    router_id: str
    topologies: dict[TopologyId, TopologyEntry]


class ShowIpOspfRibRedistributionResult(TypedDict):
    """Redistributed routes by OSPF process."""

    processes: dict[OspfProcessId, ProcessEntry]


_ROUTE = re.compile(
    rf"({IPV4_PREFIX}), type ([^,]+), metric ({NUMBER}), tag ({NUMBER}), from (.+)"
)
_VIA = re.compile(rf"via ({INTERFACE_NAME})")


def _routes(lines: list[str]) -> dict[str, RouteEntry]:
    routes: dict[str, RouteEntry] = {}
    route: RouteEntry | None = None
    for line in table_rows(lines, "OSPF Redistribution"):
        if match := _ROUTE.fullmatch(line):
            prefix, kind, metric, tag, source = match.groups()
            check_key(routes, prefix, line)
            route = {}
            if reported(kind):
                route["type"] = int(kind) if kind.isdecimal() else kind
            if reported(metric):
                route["metric"] = int(metric)
            if reported(tag):
                route["tag"] = int(tag)
            if reported(source):
                route["source"] = source
            routes[prefix] = route
        elif route is not None and (via := _VIA.fullmatch(line)):
            interface = canonical_interface_name(via[1], os=OS.CISCO_IOSXE)
            interfaces = route.setdefault("interfaces", [])
            if interface in interfaces:
                raise ValueError(f"Duplicate redistribution interface: {line}")
            interfaces.append(interface)
        else:
            raise ValueError(f"Invalid redistributed route: {line}")
    return routes


@register(OS.CISCO_IOSXE, "show ip ospf rib redistribution")
class ShowIpOspfRibRedistributionParser(
    BaseParser[
        ShowIpOspfRibRedistributionResult, "ShowIpOspfRibRedistributionResultWithNulls"
    ]
):
    """Parse 'show ip ospf rib redistribution' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfRibRedistributionResult:
        """Parse the OSPF rib redistribution output."""
        return {
            "processes": {
                pid: {
                    "router_id": router,
                    "topologies": {
                        mtid: {"name": name, "routes": _routes(rows)}
                        for mtid, name, rows in topologies(lines)
                    },
                }
                for pid, router, lines in processes(output)
            }
        }
