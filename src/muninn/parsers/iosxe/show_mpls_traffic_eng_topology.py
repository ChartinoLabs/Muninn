"""Parse IOS-XE show mpls traffic-eng topology."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AreaId, SchemaDoc
from muninn.tags import ParserTag

from ._mpls import IGP_AREA, NUMBER, IgpProcess, IgpProtocol, MplsLines, srlgs

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_traffic_eng_topology import (
        ShowMplsTrafficEngTopologyResultWithNulls,
    )


IgpId = Annotated[str, SchemaDoc("Topology node IGP ID.")]
LinkId = Annotated[str, SchemaDoc("Link index printed in the node block.")]
Priority = Annotated[str, SchemaDoc("Bandwidth priority index.")]


class Bandwidth(TypedDict):
    """Bandwidth at one priority."""

    total_allocated_kbps: NotRequired[int]
    global_pool_reservable_kbps: NotRequired[int]
    sub_pool_reservable_kbps: NotRequired[int]


class Link(TypedDict):
    """Link attributes and available bandwidth."""

    type: str
    dr: str
    neighbor_node_id: str
    generation: int
    fragment_id: str
    interface_address: str
    te_metric: NotRequired[int]
    igp_metric: NotRequired[int]
    attribute_flags: str
    srlgs: NotRequired[list[str]]
    physical_bw_kbps: NotRequired[int]
    max_reservable_bw_global_kbps: NotRequired[int]
    max_reservable_bw_sub_kbps: NotRequired[int]
    bandwidth: NotRequired[dict[Priority, Bandwidth]]


class Node(TypedDict):
    """Node and advertised links."""

    mpls_te_id: str
    node_type: str
    links: NotRequired[dict[LinkId, Link]]


class Area(TypedDict):
    """IGP topology and local system identifier when printed."""

    my_system_id: NotRequired[str]
    nodes: NotRequired[dict[IgpId, Node]]


class ShowMplsTrafficEngTopologyResult(TypedDict):
    """Global signalling parameters and IGP areas."""

    signalling_error_holddown_seconds: int
    global_link_generation: int
    igps: dict[IgpProtocol, dict[IgpProcess, dict[AreaId, Area]]]


_NODE = rf"IGP Id: (\S+), MPLS TE Id:\s*(\S+) (.+?)\s+\({IGP_AREA}\)"
_LINK = (
    rf"link\[(\d+)\]: (.+?), DR: ({IPV4_ADDRESS}), "
    r"nbr_node_id:\s*(\S+), gen:\s*(\d+)"
)


def _pools(raw: str, global_start: int, sub_start: int) -> tuple[str, str, str]:
    # Full rows can exceed the column widths. Use the divider positions when
    # there are fewer than three values so a blank never shifts a pool.
    values = raw.partition(":")[2].split()
    if len(values) != 3:
        values = [
            raw[:global_start].partition(":")[2].strip(),
            raw[global_start:sub_start].strip(),
            raw[sub_start:].strip(),
        ]
    if any(value and not re.fullmatch(NUMBER, value) for value in values):
        raise ValueError(f"Invalid bandwidth: {raw}")
    return values[0], values[1], values[2]


def _bandwidth(lines: MplsLines) -> dict[Priority, Bandwidth]:
    lines.take(r"Total Allocated\s+Reservable\s+Reservable")
    lines.take(r"BW \(kbps\)(?:\s+BW \(kbps\)){2}")
    divider = lines.raw
    lines.take(r"-+\s+-+\s+-+")
    _, global_start, sub_start = (m.start() for m in re.finditer("-+", divider))
    result: dict[Priority, Bandwidth] = {}
    while lines.line.startswith("bw["):
        raw = lines.raw
        row = lines.take(r"bw\[(\d+)\]:.*")
        if row[1] in result:
            raise ValueError(f"Duplicate bandwidth priority: {row[0]}")
        allocated, global_pool, sub_pool = _pools(raw, global_start, sub_start)
        entry = Bandwidth()
        if allocated.isdigit():
            entry["total_allocated_kbps"] = int(allocated)
        if global_pool.isdigit():
            entry["global_pool_reservable_kbps"] = int(global_pool)
        if sub_pool.isdigit():
            entry["sub_pool_reservable_kbps"] = int(sub_pool)
        result[row[1]] = entry
    return result


def _capacity(lines: MplsLines, link: Link) -> None:
    global_bw = lines.accept(
        rf"physical_bw: {NUMBER} \(kbps\), max_reservable_bw_global: {NUMBER} \(kbps\)"
    )
    if global_bw:
        if global_bw[1]:
            link["physical_bw_kbps"] = int(global_bw[1])
        if global_bw[2]:
            link["max_reservable_bw_global_kbps"] = int(global_bw[2])
    if (sub := lines.accept(rf"max_reservable_bw_sub: {NUMBER} \(kbps\)")) and sub[1]:
        link["max_reservable_bw_sub_kbps"] = int(sub[1])
    if lines.accept(r"Global Pool\s+Sub Pool"):
        link["bandwidth"] = _bandwidth(lines)


def _links(lines: MplsLines) -> dict[LinkId, Link]:
    links: dict[LinkId, Link] = {}
    while row := lines.accept(_LINK):
        if row[1] in links:
            raise ValueError(f"Duplicate topology link: {row[0]}")
        fragment = lines.take(rf"frag_id: (\S+), Intf Address: ({IPV4_ADDRESS})")
        metrics = lines.take(
            rf"TE metric: {NUMBER}, IGP metric: {NUMBER}, attribute flags: (\S+)"
        )
        link = Link(
            type=row[2],
            dr=row[3],
            neighbor_node_id=row[4],
            generation=int(row[5]),
            fragment_id=fragment[1],
            interface_address=fragment[2],
            attribute_flags=metrics[3],
        )
        if metrics[1]:
            link["te_metric"] = int(metrics[1])
        if metrics[2]:
            link["igp_metric"] = int(metrics[2])
        if (groups := srlgs(lines)) is not None:
            link["srlgs"] = groups
        _capacity(lines, link)
        links[row[1]] = link
    return links


@register(OS.CISCO_IOSXE, "show mpls traffic-eng topology")
class ShowMplsTrafficEngTopologyParser(
    BaseParser[
        ShowMplsTrafficEngTopologyResult, "ShowMplsTrafficEngTopologyResultWithNulls"
    ]
):
    """Parse MPLS TE topology, link metrics, and bandwidth by priority."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngTopologyResult:
        """Read MPLS TE topology, link metrics, and bandwidth by priority."""
        lines = MplsLines(output)
        local = lines.take(rf"My_System_id: (\S+) \({IGP_AREA}\)")
        global_info = lines.take(
            r"Signalling error holddown: (\d+) sec Global Link Generation (\d+)"
        )
        result = ShowMplsTrafficEngTopologyResult(
            signalling_error_holddown_seconds=int(global_info[1]),
            global_link_generation=int(global_info[2]),
            igps={local[2]: {local[3]: {local[4]: Area(my_system_id=local[1])}}},
        )
        while lines.line:
            row = lines.take(_NODE)
            areas = result["igps"].setdefault(row[4], {}).setdefault(row[5], {})
            nodes = areas.setdefault(row[6], Area()).setdefault("nodes", {})
            if row[1] in nodes:
                raise ValueError(f"Duplicate IGP node: {row[0]}")
            node = Node(mpls_te_id=row[2], node_type=row[3])
            if links := _links(lines):
                node["links"] = links
            nodes[row[1]] = node
        return result
