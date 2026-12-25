"""Parse 'show isis rib' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import (
    NUMBER,
    PREFIX_ATTR,
    SID_FLAGS,
    Algorithm,
    PrefixAttributes,
    Sid,
    SystemId,
    check_key,
    fields,
    interface,
    lines,
    number,
    prefix_attributes,
    sections,
    sid,
)
from muninn.parsers.iosxe._isis_rib import ATTRS, FLAGS, path_attributes, route_groups
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import IsisInstance, Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_rib import ShowIsisRibResultWithNulls


TopologyId = Annotated[str, SchemaDoc("IS-IS topology ID (TID).")]


class LabelNode(TypedDict):
    """P node and the label used to reach it."""

    address: str
    label: int


class Labels(TypedDict, total=False):
    """Segment routing information on a primary or repair path."""

    srgb: int
    range: int
    prefix_sid: Sid
    prefix_sid_from: str
    strict_spf_sid: Sid
    label: int | str
    strict_spf_label: int | str
    strict_spf_via: str


class RepairPath(Labels):
    """Repair path for the preceding next hop."""

    address: str
    interface: str
    metric: NotRequired[int]
    attributes: list[str]
    marker: NotRequired[str]
    lsp: NotRequired[int]
    next_hop: NotRequired[str]
    next_hop_interface: NotRequired[str]
    protection: NotRequired[str]
    repair_source: NotRequired[str]
    repair_source_lsp: NotRequired[int]
    p_nodes: NotRequired[dict[SystemId, LabelNode]]


class Path(Labels):
    """One path from the local IPv4 RIB."""

    distance: NotRequired[int]
    type: str
    metric: NotRequired[int]
    next_hop: str
    interface: str
    lsp_id: NotRequired[str]
    from_address: str
    tag: NotRequired[int]
    lsp: NotRequired[str]
    prefix_attr: NotRequired[PrefixAttributes]
    source_router_id: NotRequired[str]
    flags: NotRequired[list[str]]
    path_type: NotRequired[str]
    repair_path: NotRequired[RepairPath]


class Route(TypedDict):
    """Route attributes, bindings, and ordered paths."""

    prefix_attr: NotRequired[PrefixAttributes]
    source_router_id: NotRequired[str]
    prefix_sid_index: NotRequired[int]
    prefix_sid_status: NotRequired[str]
    flags: NotRequired[list[str]]
    strict_spf_sid_index: NotRequired[int]
    strict_spf_sid_status: NotRequired[str]
    strict_spf_flags: NotRequired[list[str]]
    paths: list[Path]


class Topology(TypedDict):
    """Unicast topology and its base or Flex-algo tables."""

    name: str
    topoid: str
    majornet: NotRequired[str]
    routes: NotRequired[dict[Prefix, Route]]
    flex_algorithms: NotRequired[dict[Algorithm, dict[Prefix, Route]]]


class Process(TypedDict):
    """Topologies for one IS-IS instance."""

    topologies: dict[TopologyId, Topology]


class ShowIsisRibResult(TypedDict):
    """Local IPv4 RIBs by IS-IS process."""

    processes: dict[IsisInstance, Process]


_PROCESS = re.compile(r"IPv4 local RIB for IS-IS process (\S+)")
_TOPOLOGY = re.compile(r"IPV4 unicast topology (\S+) \(TID (\d+), TOPOID (\S+)\) =+")
_ROUTE = re.compile(
    rf"({IPV4_PREFIX}){ATTRS}(?:\s+(?:prefix )?SID index "
    rf"(?:({NUMBER}) - )?([^()]+?))?\s*({FLAGS})?"
)
_STRICT = re.compile(rf"strict-SPF SID index ({NUMBER}) - ([^()]+?)\s*({FLAGS})?")
_PATH = re.compile(
    rf"\[({NUMBER})/([^/\s]+)/({NUMBER})\] via ({IPV4_ADDRESS})\((\S+)\)"
    rf"(?: (\S+))?, from ({IPV4_ADDRESS}), tag ({NUMBER})"
    r"(?:, LSP\[([\d/]+)\])?(?: -)?"
)
_LSP = re.compile(rf"LSP ([\d/]+\(\d+\)), prefix attr: {PREFIX_ATTR}")
_SID = re.compile(
    r"(?:SRGB: (\d+), range: (\d+) )?([Pp]refix-SID|strict-SPF SID) index: "
    rf"(?:(?i:none|--?|n/a|unknown|not set)|(\d+), {SID_FLAGS}(?:, from (\S+))?)"
)
_LABEL = re.compile(r"(strict-SPF )?label: ([^\s,]+),?(?: via (\S+))?")
_REPAIR = re.compile(
    rf"repair path(?:\((\?)\))?: ({IPV4_ADDRESS})\s*\((\S+)\) "
    rf"metric:\s*({NUMBER}) \(([^)]+)\)(?: LSP\[(\d+)\])?"
)


def _labels(path: Labels, row: str) -> bool:
    if match := _LABEL.fullmatch(row):
        value = int(match[2]) if match[2].isdecimal() else match[2]
        if match[1]:
            fields(
                path,
                row,
                strict_spf_label=value,
                strict_spf_via=interface(match[3]) if match[3] else None,
            )
        elif match[3]:
            raise ValueError(f"Invalid label detail: {row}")
        else:
            fields(path, row, label=value)
        return True
    if match := _SID.fullmatch(row):
        if match[1]:
            fields(path, row, srgb=int(match[1]), range=int(match[2]))
        if match[4]:
            data = sid(*match.groups()[3:10])
            if match[3] == "strict-SPF SID":
                if match[11]:
                    raise ValueError(f"Invalid strict-SPF SID: {row}")
                fields(path, row, strict_spf_sid=data)
            else:
                fields(path, row, prefix_sid=data, prefix_sid_from=match[11])
        return True
    return False


def _repair(path: RepairPath, row: str) -> None:
    if _labels(path, row):
        return
    if match := re.fullmatch(rf"next-hop: ({IPV4_ADDRESS}) \((\S+)\)", row):
        fields(path, row, next_hop=match[1], next_hop_interface=interface(match[2]))
    elif row == "next-hop: not found":
        fields(path, row, next_hop="not found")
    elif re.fullmatch(r"\S+ LFA|TI-LFA .+", row):
        fields(path, row, protection=row)
    elif match := re.fullmatch(r"repair source: (\S+?)(?:, LSP (\d+))?", row):
        fields(
            path,
            row,
            repair_source=match[1],
            repair_source_lsp=int(match[2]) if match[2] else None,
        )
    elif match := re.fullmatch(r"P node: (\S+)\[(\S+)\], label: (\d+)", row):
        nodes = path.setdefault("p_nodes", {})
        check_key(nodes, match[1], row)
        nodes[match[1]] = LabelNode(address=match[2], label=int(match[3]))
    else:
        raise ValueError(f"Invalid repair path detail: {row}")


def _details(path: Path, row: str) -> None:
    if "repair_path" in path:
        _repair(path["repair_path"], row)
    elif match := _REPAIR.fullmatch(row):
        repair = RepairPath(
            address=match[2],
            interface=interface(match[3]),
            attributes=match[5].split(","),
        )
        fields(
            repair,
            row,
            metric=number(match[4]),
            marker=match[1],
            lsp=int(match[6]) if match[6] else None,
        )
        path["repair_path"] = repair
    elif match := _LSP.fullmatch(row):
        fields(
            path, row, lsp=match[1], prefix_attr=prefix_attributes(*match.groups()[1:])
        )
    elif match := re.fullmatch(r"type: (.+)", row):
        fields(path, row, path_type=match[1])
    elif not (path_attributes(path, row) or _labels(path, row)):
        raise ValueError(f"Invalid IS-IS path detail: {row}")


def _path(header: re.Match[str], rows: list[str]) -> Path:
    path = Path(
        type=header[2],
        next_hop=header[4],
        interface=interface(header[5]),
        from_address=header[7],
    )
    fields(
        path,
        header[0],
        distance=number(header[1]),
        metric=number(header[3]),
        tag=number(header[8]),
        lsp_id=header[6],
        lsp=header[9],
    )
    for row in rows:
        _details(path, row)
    return path


def _route(header: re.Match[str], rows: list[str]) -> Route:
    entry = Route(paths=[])
    if header[2]:
        entry["prefix_attr"] = prefix_attributes(header[2], header[3], header[4])
    fields(
        entry,
        header[0],
        source_router_id=header[5],
        prefix_sid_index=number(header[6]),
        prefix_sid_status=header[7],
    )
    if header[8]:
        entry["flags"] = re.findall(r"\(([^)]+)\)", header[8])
    if rows and (match := _STRICT.fullmatch(rows[0])):
        rows.pop(0)
        fields(
            entry,
            match[0],
            strict_spf_sid_index=number(match[1]),
            strict_spf_sid_status=match[2],
        )
        if match[3]:
            entry["strict_spf_flags"] = re.findall(r"\(([^)]+)\)", match[3])
    entry["paths"] = [_path(path, block) for path, block in sections(rows, _PATH)]
    return entry


def _topology(header: re.Match[str], rows: list[str]) -> Topology:
    table = Topology(name=header[1], topoid=header[3])
    if rows and (
        match := re.fullmatch(rf"Routes under majornet ({IPV4_PREFIX}):", rows[0])
    ):
        table["majornet"] = match[1]
        rows.pop(0)
    for algorithm, group in route_groups(rows):
        routes: dict[str, Route] = {}
        if algorithm is None:
            table["routes"] = routes
        else:
            tables = table.setdefault("flex_algorithms", {})
            check_key(tables, algorithm, f"Flex-algo {algorithm}")
            tables[algorithm] = routes
        if group:
            for prefix, block in sections(group, _ROUTE):
                check_key(routes, prefix[1], prefix[0])
                routes[prefix[1]] = _route(prefix, block)
    return table


@register(
    OS.CISCO_IOSXE,
    rf"show isis rib flex-algo (?P<algorithm>\d+) "
    rf"(?P<address>{IPV4_ADDRESS}) (?P<mask>{IPV4_ADDRESS})",
    doc_template="show isis rib flex-algo <algorithm> <address> <mask>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show isis rib flex-algo (?P<algorithm>\d+) (?P<address>{IPV4_ADDRESS})",
    doc_template="show isis rib flex-algo <algorithm> <address>",
)
@register(
    OS.CISCO_IOSXE,
    r"show isis rib flex-algo (?P<algorithm>\d+)",
    doc_template="show isis rib flex-algo <algorithm>",
)
@register(OS.CISCO_IOSXE, "show isis rib flex-algo")
@register(
    OS.CISCO_IOSXE,
    rf"show isis rib (?P<address>{IPV4_ADDRESS}) (?P<mask>{IPV4_ADDRESS})",
    doc_template="show isis rib <address> <mask>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show isis rib (?P<address>{IPV4_ADDRESS})",
    doc_template="show isis rib <address>",
)
@register(OS.CISCO_IOSXE, "show isis rib")
class ShowIsisRibParser(BaseParser[ShowIsisRibResult, "ShowIsisRibResultWithNulls"]):
    """Parser for 'show isis rib'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisRibResult:
        """Parse show isis rib output."""
        processes: dict[str, Process] = {}
        for header, rows in sections(lines(output), _PROCESS):
            check_key(processes, header[1], header[0])
            process = Process(topologies={})
            for topology, block in sections(rows, _TOPOLOGY):
                check_key(process["topologies"], topology[2], topology[0])
                process["topologies"][topology[2]] = _topology(topology, block)
            processes[header[1]] = process
        return {"processes": processes}
