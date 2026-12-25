"""Parse IOS-XR show ospf mpls traffic-eng link."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AreaId, OspfProcessId
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._igp_lines import NUMBER, Lines, numbers
from ._ospf_lsa import InterfaceAddress, TeLinkId
from ._ospf_opaque import EagIndex, Priority

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospf_mpls_traffic_eng_link import ResultWithNulls


class Bandwidth(TypedDict):
    """Bandwidth limits and unreserved pools."""

    maximum_bandwidth_bytes_per_second: NotRequired[int]
    maximum_reservable_global_bytes_per_second: NotRequired[int]
    maximum_reservable_sub_bytes_per_second: NotRequired[int]
    priority_count: int
    global_pool_unreserved_bytes_per_second: dict[Priority, int]
    sub_pool_unreserved_bytes_per_second: NotRequired[dict[Priority, int]]


class Link(Bandwidth):
    """MPLS TE link and bandwidth pools."""

    fragment: int
    link_instance: int
    network_type: str
    neighbor_address: NotRequired[str]
    admin_metric_te: NotRequired[int]
    out_interface_id: int
    affinity_bit: NotRequired[str]
    extended_admin_group: NotRequired[int]
    eag: NotRequired[dict[EagIndex, str]]


class Area(TypedDict, total=False):
    """Initialization state or the advertised links in the area."""

    initialized: bool
    link_count: int
    area_instance: int
    links: dict[TeLinkId, dict[InterfaceAddress, Link]]


class Process(TypedDict):
    """MPLS TE areas for one OSPF process."""

    router_id: str
    areas: dict[AreaId, Area]


class Result(TypedDict):
    """OSPF processes with MPLS TE link information."""

    processes: dict[OspfProcessId, Process]


def _pool(lines: Lines) -> dict[str, int]:
    values: dict[str, str] = {}
    priority = rf"Priority (\d+)\s*:\s*{NUMBER}"
    while row := lines.take(priority + r"\s+" + priority):
        for i in (1, 3):
            check_new(values, row[i], row[0])
            values[row[i]] = row[i + 1]
    return numbers(**values)


def _bandwidth(lines: Lines) -> Bandwidth:
    lines.require(r"\(all bandwidths in bytes/sec\)")
    maximum = lines.require(rf"Maximum bandwidth\s*:\s*{NUMBER}")
    reserved = lines.require(
        rf"Maximum global pool reservable bandwidth\s*:\s*{NUMBER}"
    )
    sub = lines.take(rf"Maximum sub pool reservable bandwidth\s*:\s*{NUMBER}")
    count = lines.require(r"Number of Priority\s*:\s*(\d+)")
    lines.require("Global pool unreserved BW")
    bandwidth = Bandwidth(
        **numbers(
            maximum_bandwidth_bytes_per_second=maximum[1],
            maximum_reservable_global_bytes_per_second=reserved[1],
        ),
        priority_count=int(count[1]),
        global_pool_unreserved_bytes_per_second=_pool(lines),
    )
    if sub and sub[1].isdecimal():
        bandwidth["maximum_reservable_sub_bytes_per_second"] = int(sub[1])
    if lines.take("Sub pool unreserved BW"):
        bandwidth["sub_pool_unreserved_bytes_per_second"] = _pool(lines)
    return bandwidth


def _area(lines: Lines, count: str, instance: str) -> Area:
    links: dict[str, dict[str, Link]] = {}
    while m := lines.take(
        r"Link is associated with fragment (\d+)\. Link instance is (\d+)"
    ):
        network = lines.require(r"Link connected to (.+) network")
        link_id = lines.require(rf"Link ID\s*:\s*({IPV4_ADDRESS})")
        address = lines.require(rf"Interface Address\s*:\s*({IPV4_ADDRESS})")
        interfaces = links.setdefault(link_id[1], {})
        check_new(interfaces, address[1], address[0])
        neighbor = lines.take(rf"Neighbor Address\s*:\s*({IPV4_ADDRESS})")
        metric = lines.require(rf"Admin Metric\s*:\s*TE:\s*{NUMBER}")
        bandwidth = _bandwidth(lines)
        link = Link(
            **bandwidth,
            fragment=int(m[1]),
            link_instance=int(m[2]),
            network_type=network[1],
            **numbers(admin_metric_te=metric[1]),
            out_interface_id=int(lines.require(r"Out Interface ID\s*:\s*(\d+)")[1]),
        )
        if (bit := lines.take(r"Affinity Bit\s*:\s*(.+)")) and not placeholder(bit[1]):
            link["affinity_bit"] = bit[1]
        if group := lines.take(r"Extended Admin Group\s*:\s*(\d+)"):
            link["extended_admin_group"] = int(group[1])
        if neighbor:
            link["neighbor_address"] = neighbor[1]
        groups: dict[str, str] = {}
        while eag := lines.take(r"EAG\[(\d+)\]:\s*(\S+)"):
            check_new(groups, eag[1], eag[0])
            groups[eag[1]] = eag[2]
        if groups:
            link["eag"] = {k: v for k, v in groups.items() if not placeholder(v)}
        interfaces[address[1]] = link
    return Area(link_count=int(count), area_instance=int(instance), links=links)


def _areas(lines: Lines) -> dict[str, Area]:
    areas: dict[str, Area] = {}
    while lines.line.startswith("Area "):
        if m := lines.take(r"Area (\S+) MPLS TE not initialized"):
            area = Area(initialized=False)
        else:
            m = lines.require(
                r"Area (\S+) has (\d+) MPLS TE links\. Area instance is (\d+)\."
            )
            area = _area(lines, m[2], m[3])
        check_new(areas, m[1], m[0])
        areas[m[1]] = area
    if not areas:
        raise ValueError(lines.line or "Missing MPLS TE area")
    return areas


@register(OS.CISCO_IOSXR, "show ospf mpls traffic-eng link")
class ShowOspfMplsTrafficEngLinkParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show ospf mpls traffic-eng link output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result = Result(processes={})
        while lines.line:
            m = lines.require(
                rf"OSPF Router with ID \(({IPV4_ADDRESS})\) \(Process ID (\S+)\)"
            )
            check_new(result["processes"], m[2], m[0])
            result["processes"][m[2]] = Process(router_id=m[1], areas=_areas(lines))
        if not result["processes"]:
            raise ValueError("Missing OSPF process")
        return result
