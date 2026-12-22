"""Parser for 'show ip eigrp topology' command on IOS and IOS-XE."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_ip_eigrp_topology import (
        ShowIpEigrpTopologyResultWithNulls,
    )

PathSource = Annotated[
    str,
    SchemaDoc(
        "Next-hop address or route origin, such as `Connected` or `+Redistributed`."
    ),
]
AsNumber = Annotated[str, SchemaDoc("EIGRP autonomous system number.")]


class PathEntry(TypedDict):
    """Schema for a single EIGRP path (next-hop)."""

    next_hop: str
    interface: NotRequired[str]
    composite_distance: NotRequired[int]
    reported_distance: NotRequired[int]


class RouteFields(TypedDict):
    """Schema for a single EIGRP topology table entry."""

    code: str
    successor_count: int
    feasible_distance: NotRequired[int]
    tag: NotRequired[int]


class TopologyEntry(RouteFields):
    """Unscoped routes retain the original IOS path list."""

    paths: list[PathEntry]


class VrfRoute(RouteFields):
    """Paths for a VRF route keyed by next hop."""

    paths: dict[PathSource, PathEntry]


class AutonomousSystemEntry(TypedDict):
    """Schema for a single EIGRP autonomous system topology section."""

    as_number: int
    router_id: str
    routes: dict[Prefix, TopologyEntry]


class VrfSystem(TypedDict):
    """One autonomous system in a VRF."""

    router_id: str
    routes: dict[Prefix, VrfRoute]
    virtual_router: NotRequired[str]
    topology: NotRequired[str]
    topology_id: NotRequired[int]


class VrfTopology(TypedDict):
    """Autonomous systems in one VRF."""

    autonomous_systems: dict[AsNumber, VrfSystem]


class ShowIpEigrpTopologyResult(TypedDict):
    """Topology sections grouped by whether they name a VRF."""

    autonomous_systems: NotRequired[dict[AsNumber, AutonomousSystemEntry]]
    vrfs: NotRequired[dict[VrfName, VrfTopology]]


# Header line identifying AS and router ID
# Matches both "IP-EIGRP Topology Table" and "EIGRP-IPv4 Topology Table"
_AS_HEADER_RE = re.compile(
    r"^(?:IP-EIGRP|EIGRP-IPv[46])(?: VR\((\S+)\))?"
    r"\s+Topology Table for AS\((\d+)\)/ID\(([^)]+)\)"
    r"(?: VRF\((\S+)\))?$"
)
_TOPOLOGY_RE = re.compile(r"Topology\((\S+)\) TID\((\d+)\) VRF\((\S+)\)")


# Route prefix line: P 10.1.1.0/24, 2 successors, FD is 264448[, tag is 53471]
_ROUTE_RE = re.compile(
    r"^(?P<code>[PpAaUuQqRrSs])\s+"
    r"(?P<prefix>\S+/\d+),\s+"
    r"(?P<successors>\d+)\s+successors?,\s+"
    r"FD is (?P<fd>[^,\s]+)"
    r"(?:,\s+tag is (?P<tag>\d+))?\s*$"
)

# Via line: via <next_hop> [(<composite>/<reported>)], <interface>
_VIA_RE = re.compile(
    r"^\s*via\s+(?P<next_hop>\S+)"
    r"(?:\s+\((?P<composite>\d+)/(?P<reported>\d+)\))?"
    r"(?:,\s+(?P<interface>\S+))?\s*$"
)


def _parse_path(match: re.Match[str], *, scoped: bool) -> PathEntry:
    path: PathEntry = {"next_hop": match["next_hop"]}
    if match["composite"]:
        # The original unscoped path list must retain its exact values.
        if scoped:
            path["composite_distance"] = int(match["composite"])
        path["reported_distance"] = int(match["reported"])
    if match["interface"]:
        path["interface"] = canonical_interface_name(
            match["interface"], os=OS.CISCO_IOS
        )
    return path


def parse_routes(lines: list[str], *, scoped: bool = False) -> dict[str, TopologyEntry]:
    """Parse route entries from a set of lines within one AS section."""
    routes: dict[str, TopologyEntry] = {}
    current_entry: TopologyEntry | None = None

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("Codes:", "r - reply")):
            continue

        route_match = _ROUTE_RE.match(stripped)
        if route_match:
            current_prefix = route_match.group("prefix")
            if scoped and current_prefix in routes:
                msg = f"Repeated EIGRP prefix {current_prefix}"
                raise ValueError(msg)
            fd_str = route_match.group("fd")
            current_entry = TopologyEntry(
                code=route_match.group("code"),
                successor_count=int(route_match.group("successors")),
                paths=[],
            )
            # FD can be "Inaccessible" for unreachable routes
            if fd_str != "Inaccessible":
                current_entry["feasible_distance"] = int(fd_str)
            tag_str = route_match.group("tag")
            if tag_str is not None:
                current_entry["tag"] = int(tag_str)
            routes[current_prefix] = current_entry
            continue

        via_match = _VIA_RE.match(stripped)
        if via_match and current_entry is not None:
            current_entry["paths"].append(_parse_path(via_match, scoped=scoped))
        elif scoped and re.match(
            r"(?:[PpAaUuQqRrSs]\s+\S+/\d+,|via\s+\S+\s+\()", stripped
        ):
            msg = f"Invalid EIGRP topology row: {stripped}"
            raise ValueError(msg)
    return routes


def _sections(lines: list[str]) -> Iterator[tuple[re.Match[str], list[str]]]:
    header = None
    body: list[str] = []
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if match := _AS_HEADER_RE.match(line):
            if header:
                yield header, body
            header = match
            body = []
        elif header:
            body.append(line)
    if header:
        yield header, body


def split_as_sections(lines: list[str]) -> list[tuple[int, str, list[str]]]:
    """Return AS numbers, router IDs and route lines for the IPv6 parser."""
    return [(int(header[2]), header[3], body) for header, body in _sections(lines)]


def _key_paths(route: TopologyEntry) -> VrfRoute:
    paths = {path["next_hop"]: path for path in route["paths"]}
    if len(paths) != len(route["paths"]):
        msg = "Duplicate next hop for EIGRP prefix"
        raise ValueError(msg)
    result = VrfRoute(
        code=route["code"], successor_count=route["successor_count"], paths=paths
    )
    if "feasible_distance" in route:
        result["feasible_distance"] = route["feasible_distance"]
    if "tag" in route:
        result["tag"] = route["tag"]
    return result


def _parse_section(
    header: re.Match[str],
    lines: list[str],
    systems: dict[str, AutonomousSystemEntry],
    vrfs: dict[str, VrfTopology],
) -> None:
    virtual_router, number, router_id, vrf = header.groups()
    topology = None
    if virtual_router:
        topology = next(
            (m for line in lines if (m := _TOPOLOGY_RE.fullmatch(line))), None
        )
        if not topology:
            msg = "Missing named EIGRP topology"
            raise ValueError(msg)
        vrf = topology[3]

    routes = parse_routes(lines, scoped=bool(vrf))
    if not vrf:
        systems[str(int(number))] = AutonomousSystemEntry(
            as_number=int(number), router_id=router_id, routes=routes
        )
        return

    scoped = vrfs.setdefault(vrf, {"autonomous_systems": {}})["autonomous_systems"]
    if number in scoped:
        msg = f"Duplicate EIGRP AS {number} in VRF {vrf}"
        raise ValueError(msg)
    entry = VrfSystem(
        router_id=router_id,
        routes={prefix: _key_paths(route) for prefix, route in routes.items()},
    )
    if topology:
        entry.update(
            virtual_router=virtual_router,
            topology=topology[1],
            topology_id=int(topology[2]),
        )
    scoped[number] = entry


@register(OS.CISCO_IOSXE, r"show ip eigrp vrf (?P<vrf>\S+) topology")
@register(OS.CISCO_IOSXE, "show ip eigrp topology")
@register(OS.CISCO_IOS, "show ip eigrp topology")
class ShowIpEigrpTopologyParser(
    BaseParser[ShowIpEigrpTopologyResult, "ShowIpEigrpTopologyResultWithNulls"]
):
    """Parser for 'show ip eigrp topology' command.

    Example output:
        IP-EIGRP Topology Table for AS(100)/ID(10.255.11.6)
        P 66.128.208.232/32, 2 successors, FD is 264448
                via 10.254.11.9, TenGigabitEthernet1/1
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.EIGRP,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpEigrpTopologyResult:
        """Parse 'show ip eigrp topology' output.

        Args:
            output: Raw CLI output from 'show ip eigrp topology' command.

        Returns:
            Parsed data.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        autonomous_systems: dict[str, AutonomousSystemEntry] = {}
        vrfs: dict[str, VrfTopology] = {}
        for header, lines in _sections(output.splitlines()):
            _parse_section(header, lines, autonomous_systems, vrfs)

        result: ShowIpEigrpTopologyResult = {}
        if autonomous_systems:
            result["autonomous_systems"] = autonomous_systems
        if vrfs:
            result["vrfs"] = vrfs
        if not result:
            msg = "No EIGRP topology data found in output"
            raise ValueError(msg)
        return result
