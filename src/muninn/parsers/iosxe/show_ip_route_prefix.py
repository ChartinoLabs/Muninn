"""Parse IPv4 route lookups on IOS and IOS-XE."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_route_prefix import ShowIpRoutePrefixResultWithNulls


class LastUpdate(TypedDict):
    """Source and age of the last update."""

    from_address: str
    interface: NotRequired[str]
    age: str


class RepairPath(TypedDict):
    """Alternate forwarding path."""

    next_hop: str
    interface: str


class RouteDetailPath(TypedDict):
    """One routing descriptor block."""

    selected: NotRequired[bool]
    next_hop: NotRequired[str]
    directly_connected: NotRequired[bool]
    from_address: NotRequired[str]
    age: NotRequired[str]
    interface: NotRequired[str]
    attributes: NotRequired[list[str]]
    opaque_ptr: NotRequired[str]
    metric: int
    traffic_share_count: int
    total_delay_microseconds: NotRequired[int]
    minimum_bandwidth_kbit: NotRequired[int]
    reliability: NotRequired[str]
    minimum_mtu_bytes: NotRequired[int]
    loading: NotRequired[str]
    hops: NotRequired[int]
    as_hops: NotRequired[int]
    tag: NotRequired[int]
    label: NotRequired[str]
    mpls_flags: NotRequired[str]
    repair_path: NotRequired[RepairPath]


class RouteDetail(TypedDict):
    """Route source, redistribution, and forwarding paths."""

    prefix: str
    mask: int
    supernet: NotRequired[bool]
    known_via: str
    distance: int
    metric: int
    connected: NotRequired[bool]
    candidate_default: NotRequired[bool]
    route_type: NotRequired[str]
    tag: NotRequired[int]
    redistributing_via: NotRequired[str]
    advertised_by: NotRequired[str]
    route_map: NotRequired[str]
    last_update: NotRequired[LastUpdate]
    sr_incoming_label: NotRequired[str]
    paths: NotRequired[list[RouteDetailPath]]


class ShowIpRoutePrefixResult(TypedDict):
    """Detailed route entries keyed by prefix and mask length."""

    routing_table: NotRequired[str]
    routes: dict[Prefix, RouteDetail]


_LOOKUP = rf"{IPV4_ADDRESS}(?:/\d{{1,2}})?"
_ENTRY = re.compile(rf"Routing entry for ({IPV4_ADDRESS})/(\d+)(, supernet)?")
_KNOWN = re.compile(
    r'Known via "([^"]+)", distance (\d+), metric (\d+)( \(connected\))?'
    r"(, candidate default path)?(?:, type (.+))?"
)
_UPDATE = re.compile(
    rf"Last update from ({IPV4_ADDRESS})(?: on ({INTERFACE_NAME}),)? (\S+) ago"
)
_PATH = re.compile(
    rf"(\* )?({IPV4_ADDRESS}|directly connected)"
    rf"(?:, from ({IPV4_ADDRESS}), (\S+) ago)?(?:, via ({INTERFACE_NAME}))?"
    r"((?:, [^,\s]+)*)"
)
_METRIC = re.compile(r"Route metric is (\d+), traffic share count is (\d+)")
_REPAIR = re.compile(rf"Repair Path: ({IPV4_ADDRESS}), via ({INTERFACE_NAME})")


def _missing_label(value: str) -> bool:
    return value.casefold() in {"none", "-", "--", "n/a", "unknown", "not set"}


def _unfold(output: str) -> list[str]:
    """Join comma-delimited continuations without consuming unrelated rows."""
    lines: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if lines and lines[-1].endswith(","):
            lines[-1] += " " + line
        else:
            lines.append(line)
    return lines


def _attributes(lines: list[str]) -> Iterator[str]:
    """Each attribute starts with a distinct keyword except the two MPLS lines."""
    seen: set[str] = set()
    for line in lines:
        key = (
            line.partition(":")[0]
            if line.startswith("MPLS ")
            else line.partition(" ")[0]
        )
        if key in seen:
            raise ValueError(f"Duplicate route attribute: {line}")
        seen.add(key)
        yield line


def _advertised(route: RouteDetail, match: re.Match[str]) -> None:
    route["advertised_by"] = match[1]
    if match[2]:
        route["route_map"] = match[2]


def _route_field(route: RouteDetail, line: str) -> None:
    if match := re.fullmatch(r"Tag (\d+)(?:, type (.+))?", line):
        route["tag"] = int(match[1])
        if match[2] and "route_type" in route:
            raise ValueError(f"Duplicate route type: {line}")
        if match[2]:
            route["route_type"] = match[2]
    elif match := re.fullmatch(r"Redistributing via (.+)", line):
        route["redistributing_via"] = match[1]
    elif match := re.fullmatch(r"Advertised by (.+?)(?: route-map (\S+))?", line):
        _advertised(route, match)
    elif match := _UPDATE.fullmatch(line):
        update = LastUpdate(from_address=match[1], age=match[3])
        if match[2]:
            update["interface"] = canonical_interface_name(match[2], os=OS.CISCO_IOSXE)
        route["last_update"] = update
    elif match := re.fullmatch(r"SR Incoming Label: (.+)", line):
        if not _missing_label(match[1]):
            route["sr_incoming_label"] = match[1]
    else:
        raise ValueError(f"Invalid route attribute: {line}")


def _path_field(path: RouteDetailPath, line: str) -> None:
    if match := re.fullmatch(r"AS Hops (\d+)", line):
        path["as_hops"] = int(match[1])
    elif match := re.fullmatch(r"Route tag (\d+)", line):
        path["tag"] = int(match[1])
    elif match := re.fullmatch(r"MPLS label: (.+)", line):
        if not _missing_label(match[1]):
            path["label"] = match[1]
    elif match := re.fullmatch(r"MPLS Flags: (.+)", line):
        path["mpls_flags"] = match[1]
    elif match := _REPAIR.fullmatch(line):
        path["repair_path"] = RepairPath(
            next_hop=match[1],
            interface=canonical_interface_name(match[2], os=OS.CISCO_IOSXE),
        )
    elif match := re.fullmatch(
        r"Total delay is (\d+) microseconds, minimum bandwidth is (\d+) Kbit", line
    ):
        path["total_delay_microseconds"] = int(match[1])
        path["minimum_bandwidth_kbit"] = int(match[2])
    elif match := re.fullmatch(r"Reliability (\d+/\d+), minimum MTU (\d+) bytes", line):
        path["reliability"] = match[1]
        path["minimum_mtu_bytes"] = int(match[2])
    elif match := re.fullmatch(r"Loading (\d+/\d+), Hops (\d+)", line):
        path["loading"] = match[1]
        path["hops"] = int(match[2])
    else:
        raise ValueError(f"Invalid routing descriptor attribute: {line}")


def _path(block: list[str]) -> RouteDetailPath:
    match = _PATH.fullmatch(block[0])
    pointer = (
        re.fullmatch(r"opaque_ptr (0x[\da-fA-F]+)", block[1])
        if len(block) > 1
        else None
    )
    index = 2 if pointer else 1
    metric = _METRIC.fullmatch(block[index]) if len(block) > index else None
    if not match or not metric:
        raise ValueError(f"Invalid routing descriptor: {block}")
    path = RouteDetailPath(metric=int(metric[1]), traffic_share_count=int(metric[2]))
    selected, hop, source, age, interface, attributes = match.groups()
    if selected:
        path["selected"] = True
    if hop == "directly connected":
        path["directly_connected"] = True
    else:
        path["next_hop"] = hop
    if source:
        path["from_address"] = source
        path["age"] = age
    if interface:
        path["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    if attributes:
        path["attributes"] = attributes.split(", ")[1:]
    if pointer:
        path["opaque_ptr"] = pointer[1]
    for line in _attributes(block[index + 1 :]):
        _path_field(path, line)
    return path


def _paths(rows: list[str]) -> list[RouteDetailPath]:
    paths: list[RouteDetailPath] = []
    block: list[str] = []
    for line in rows:
        if block and _PATH.fullmatch(line):
            paths.append(_path(block))
            block = []
        block.append(line)
    paths.append(_path(block))
    return paths


def _route(lines: list[str]) -> RouteDetail:
    entry = _ENTRY.fullmatch(lines[0]) if lines else None
    known = _KNOWN.fullmatch(lines[1]) if len(lines) > 1 else None
    if not entry or not known:
        raise ValueError(f"Invalid routing entry: {lines}")
    heading = "Routing Descriptor Blocks:"
    index = lines.index(heading) if heading in lines else len(lines)
    route = RouteDetail(
        prefix=entry[1],
        mask=int(entry[2]),
        known_via=known[1],
        distance=int(known[2]),
        metric=int(known[3]),
    )
    if rows := lines[index + 1 :]:
        route["paths"] = _paths(rows)
    if entry[3]:
        route["supernet"] = True
    if known[4]:
        route["connected"] = True
    if known[5]:
        route["candidate_default"] = True
    if known[6]:
        route["route_type"] = known[6]
    for line in _attributes(lines[2:index]):
        _route_field(route, line)
    return route


@register(
    OS.CISCO_IOSXE,
    r"show ip route multicast"
    r" topology (?P<topology>[^\s|]+)"
    rf" (?P<prefix>{_LOOKUP})",
    doc_template="show ip route multicast topology <topology> <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip route multicast vrf (?P<vrf>[^\s|]+)"
    r" topology (?P<topology>[^\s|]+)"
    rf" (?P<prefix>{_LOOKUP})",
    doc_template="show ip route multicast vrf <vrf> topology <topology> <prefix>",
)
@register(OS.CISCO_IOS, rf"show ip route (?P<prefix>{_LOOKUP})")
@register(OS.CISCO_IOSXE, rf"show ip route (?P<prefix>(?!0\.0\.0\.0$){_LOOKUP})")
@register(OS.CISCO_IOS, rf"show ip route vrf (?P<vrf>\S+) (?P<prefix>{_LOOKUP})")
@register(OS.CISCO_IOSXE, rf"show ip route vrf (?P<vrf>\S+) (?P<prefix>{_LOOKUP})")
class ShowIpRoutePrefixParser(
    BaseParser[ShowIpRoutePrefixResult, "ShowIpRoutePrefixResultWithNulls"]
):
    """Parse show ip route with an IPv4 lookup argument."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRoutePrefixResult:
        """Key the route by the returned prefix, which may cover the query."""
        lines = _unfold(output)
        result = ShowIpRoutePrefixResult(routes={})
        if lines and re.fullmatch(r"\S+[>#]", lines[-1]):
            lines.pop()
        if lines and re.match(r"(?:\S*[>#]\s*)?show ip route ", lines[0], re.I):
            lines.pop(0)
        if lines and (table := re.fullmatch(r"Routing Table: (\S+)", lines[0])):
            result["routing_table"] = table[1]
            lines.pop(0)
        route = _route(lines)
        result["routes"][f"{route['prefix']}/{route['mask']}"] = route
        return result
