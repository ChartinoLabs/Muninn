"""Parse 'show isis ipv6 rib' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import (
    NUMBER,
    Algorithm,
    PrefixAttributes,
    SystemId,
    check_key,
    fields,
    interface,
    lines,
    number,
    prefix_attributes,
    sections,
)
from muninn.parsers.iosxe._isis_rib import ATTRS, path_attributes, route_groups
from muninn.registry import register
from muninn.schema import IsisInstance, Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_ipv6_rib import ShowIsisIpv6RibResultWithNulls


class SegmentNode(TypedDict):
    """SRv6 forwarding segment."""

    sid: str
    behavior: NotRequired[str]
    flavors: NotRequired[str]
    reserved_behavior: NotRequired[int]


class Segments(TypedDict, total=False):
    """Forwarding information on a primary or repair path."""

    srv6_fwd_id: int
    p_nodes: dict[SystemId, SegmentNode]
    q_nodes: dict[SystemId, SegmentNode]


class RepairPath(Segments):
    """IPv6 repair next hop and protection details."""

    next_hop: str
    interface: str
    metric: NotRequired[int]
    attributes: list[str]
    protection: NotRequired[str]
    repair_source: NotRequired[str]
    metric_to_prefix: NotRequired[int]


class Ipv6Path(Segments):
    """One next hop or explicit path for an IPv6 route."""

    type: str
    metric: NotRequired[int]
    next_hop: NotRequired[str]
    interface: NotRequired[str]
    via: NotRequired[str]
    tag: NotRequired[int]
    lsp: NotRequired[str]
    prefix_attr: NotRequired[PrefixAttributes]
    source_router_id: NotRequired[str]
    flags: NotRequired[list[str]]
    repair_path: NotRequired[RepairPath]


class Ipv6Route(TypedDict):
    """IPv6 prefix and its ordered paths."""

    marker: NotRequired[str]
    prefix_attr: NotRequired[PrefixAttributes]
    source_router_id: NotRequired[str]
    algorithm: NotRequired[int]
    paths: list[Ipv6Path]


class Ipv6Process(TypedDict, total=False):
    """Base and Flex-algo routes."""

    routes: dict[Prefix, Ipv6Route]
    flex_algorithms: dict[Algorithm, dict[Prefix, Ipv6Route]]


class ShowIsisIpv6RibResult(TypedDict):
    """Local IPv6 RIBs by IS-IS process."""

    processes: dict[IsisInstance, Ipv6Process]


_PROCESS = re.compile(r"IS-IS IPv6 process (\S+), local RIB")
_ROUTE = re.compile(rf"(?:(\*)\s+)?([a-fA-F\d:]+/\d+){ATTRS}")
_PATH = re.compile(
    rf"via (?:([^/\s]+)/(\S+)|(\S+) SRv6-Fwd-Id ({NUMBER})), type (\S+)\s+"
    rf"metric ({NUMBER})(?: (?:tag ({NUMBER})|LSP \[([^\]]+)\]))?(?: -)?"
)
_REPAIR = re.compile(
    rf"repair path: via ([^/\s]+)/(\S+) metric: ({NUMBER}) \(([^)]+)\)"
)
_NODE = re.compile(
    r"([PQ]) node: (\S+) SID (\S+)(?: (\S+) \(([^)]+)\)| reserved behavior: (\d+))?"
)


def _segment(path: Segments, row: str) -> bool:
    match = _NODE.fullmatch(row)
    if not match:
        return False
    nodes = (
        path.setdefault("p_nodes", {})
        if match[1] == "P"
        else path.setdefault("q_nodes", {})
    )
    check_key(nodes, match[2], row)
    node = SegmentNode(sid=match[3])
    fields(node, row, behavior=match[4], flavors=match[5])
    if match[6]:
        node["reserved_behavior"] = int(match[6])
    nodes[match[2]] = node
    return True


def _repair(entry: RepairPath, row: str) -> None:
    if _segment(entry, row):
        return
    if re.fullmatch(r"TI-LFA .+", row):
        fields(entry, row, protection=row)
    elif match := re.fullmatch(rf"SRv6-Fwd-Id ({NUMBER})", row):
        fields(entry, row, srv6_fwd_id=number(match[1]))
    elif match := re.fullmatch(
        rf"repair source: (\S+), metric to pfx: ({NUMBER})", row
    ):
        fields(entry, row, repair_source=match[1], metric_to_prefix=number(match[2]))
    else:
        raise ValueError(f"Invalid IPv6 repair detail: {row}")


def _path(header: re.Match[str], rows: list[str]) -> Ipv6Path:
    path = Ipv6Path(type=header[5])
    if header[1]:
        path.update(next_hop=header[1], interface=interface(header[2]))
    else:
        fields(path, header[0], via=header[3], srv6_fwd_id=number(header[4]))
    fields(
        path, header[0], metric=number(header[6]), tag=number(header[7]), lsp=header[8]
    )
    for row in rows:
        if "repair_path" in path:
            _repair(path["repair_path"], row)
        elif match := _REPAIR.fullmatch(row):
            path["repair_path"] = RepairPath(
                next_hop=match[1],
                interface=interface(match[2]),
                attributes=match[4].split(","),
            )
            fields(path["repair_path"], row, metric=number(match[3]))
        elif not (_segment(path, row) or path_attributes(path, row)):
            raise ValueError(f"Invalid IPv6 path detail: {row}")
    return path


def _routes(rows: list[str]) -> dict[str, Ipv6Route]:
    routes: dict[str, Ipv6Route] = {}
    for header, block in sections(rows, _ROUTE):
        check_key(routes, header[2], header[0])
        route = Ipv6Route(paths=[])
        fields(route, header[0], marker=header[1], source_router_id=header[6])
        if header[3]:
            route["prefix_attr"] = prefix_attributes(header[3], header[4], header[5])
        if block and (match := re.fullmatch(r"Algorithm: (\d+)", block[0])):
            route["algorithm"] = int(match[1])
            block.pop(0)
        route["paths"] = [
            _path(match, details) for match, details in sections(block, _PATH)
        ]
        routes[header[2]] = route
    return routes


@register(
    OS.CISCO_IOSXE,
    r"show isis ipv6 rib flex-algo (?P<algorithm>\d+) (?P<prefix>[a-fA-F\d:]+/\d+)",
    doc_template="show isis ipv6 rib flex-algo <algorithm> <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show isis ipv6 rib (?P<prefix>[a-fA-F\d:]+/\d+)",
    doc_template="show isis ipv6 rib <prefix>",
)
@register(OS.CISCO_IOSXE, "show isis ipv6 rib")
class ShowIsisIpv6RibParser(
    BaseParser[ShowIsisIpv6RibResult, "ShowIsisIpv6RibResultWithNulls"]
):
    """Parser for 'show isis ipv6 rib'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisIpv6RibResult:
        """Parse show isis ipv6 rib output."""
        processes: dict[str, Ipv6Process] = {}
        for header, rows in sections(lines(output), _PROCESS):
            check_key(processes, header[1], header[0])
            process = Ipv6Process()
            for algorithm, group in route_groups(rows):
                if algorithm is None:
                    process["routes"] = _routes(group)
                else:
                    tables = process.setdefault("flex_algorithms", {})
                    check_key(tables, algorithm, f"Flex-algo {algorithm}")
                    tables[algorithm] = _routes(group) if group else {}
            processes[header[1]] = process
        if not any(processes.values()):
            raise ValueError("No IPv6 IS-IS routes")
        return {"processes": processes}
