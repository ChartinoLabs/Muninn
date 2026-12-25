"""Parse IOS-XE show mpls traffic-eng link-management summary."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AreaId, InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import IGP_AREA, NUMBER, IgpProcess, IgpProtocol, MplsLines, srlgs

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_traffic_eng_link_management_summary import (
        ShowMplsTrafficEngLinkManagementSummaryResultWithNulls,
    )


DescriptorName = Annotated[str, SchemaDoc("Switching capability descriptor name.")]


class Area(TypedDict):
    """Flooding and router information for an IGP area."""

    flooding_protocol: str
    flooding_status: str
    periodic_flooding: str
    interval_seconds: NotRequired[int]
    next_in_seconds: NotRequired[int]
    flooded_links: NotRequired[int]
    igp_system_id: str
    mpls_te_router_id: str
    neighbors: NotRequired[int]


class Descriptor(TypedDict):
    """Interface switching capability and encoding."""

    switching_capability: str
    encoding: str


class ReservableBandwidth(TypedDict):
    """Maximum reservable bandwidth and current reservations."""

    bandwidth_kbps: NotRequired[int]
    reserved_in_percent: NotRequired[int]
    reserved_out_percent: NotRequired[int]


class Link(TypedDict):
    """TE link status and admission settings."""

    address: str
    local_interface_id: str
    srlgs: NotRequired[list[str]]
    descriptors: NotRequired[dict[DescriptorName, Descriptor]]
    label_type: NotRequired[str]
    physical_bandwidth_kbps: NotRequired[int]
    max_res_global_bw: NotRequired[ReservableBandwidth]
    max_res_sub_bw: NotRequired[ReservableBandwidth]
    mpls_te_link_state: list[str]
    inbound_admission: NotRequired[str]
    outbound_admission: NotRequired[str]
    ip_mtu: NotRequired[int]
    mpls_mtu: NotRequired[int]


class ShowMplsTrafficEngLinkManagementSummaryResult(TypedDict):
    """System, area, and link information."""

    links_count: int
    flooding_system: str
    igps: NotRequired[dict[IgpProtocol, dict[IgpProcess, dict[AreaId, Area]]]]
    links: NotRequired[dict[InterfaceName, Link]]


def _area(lines: MplsLines) -> Area:
    protocol = lines.take(r"Flooding Protocol:\s+(.+)")
    status = lines.take(r"Flooding Status:\s+(.+)")
    periodic = lines.take(
        rf"Periodic Flooding:\s+(\S+)(?: \(every {NUMBER} seconds, "
        rf"next in {NUMBER} seconds\))?"
    )
    flooded = lines.take(rf"Flooded Links:\s+{NUMBER}")
    area = Area(
        flooding_protocol=protocol[1],
        flooding_status=status[1],
        periodic_flooding=periodic[1],
        igp_system_id=lines.take(r"IGP System ID:\s+(\S+)")[1],
        mpls_te_router_id=lines.take(r"MPLS TE Router ID:\s+(\S+)")[1],
    )
    if flooded[1]:
        area["flooded_links"] = int(flooded[1])
    if (neighbors := lines.accept(rf"Neighbors:\s+{NUMBER}")) and neighbors[1]:
        area["neighbors"] = int(neighbors[1])
    if periodic[2]:
        area["interval_seconds"] = int(periodic[2])
    if periodic[3]:
        area["next_in_seconds"] = int(periodic[3])
    return area


def _reservable(lines: MplsLines, pool: str) -> ReservableBandwidth | None:
    row = lines.accept(
        rf"Max Res {pool} BW:\s+{NUMBER} kbits/sec "
        rf"\(reserved: {NUMBER}% in, {NUMBER}% out\)"
    )
    if not row:
        return None
    result = ReservableBandwidth()
    if row[1]:
        result["bandwidth_kbps"] = int(row[1])
    if row[2]:
        result["reserved_in_percent"] = int(row[2])
    if row[3]:
        result["reserved_out_percent"] = int(row[3])
    return result


def _descriptors(lines: MplsLines) -> dict[DescriptorName, Descriptor]:
    descriptors: dict[DescriptorName, Descriptor] = {}
    while row := lines.accept(r"(\S+):\s+Intfc Switching Cap (\S+), Encoding (\S+)"):
        if row[1] in descriptors:
            raise ValueError(f"Duplicate descriptor: {row[0]}")
        descriptors[row[1]] = Descriptor(switching_capability=row[2], encoding=row[3])
    return descriptors


def _link(lines: MplsLines, address: str) -> Link:
    local = lines.take(r"Local Intfc ID:\s+(\S+)")
    lines.take("Link Status:")
    groups = srlgs(lines)
    desc = lines.accept("Intfc Switching Capability Descriptors:")
    descriptors = _descriptors(lines) if desc else None
    label = lines.accept(r"Link Label Type:\s+(.+)")
    bandwidth = lines.accept(rf"Physical Bandwidth:\s+{NUMBER} kbits/sec")
    global_bw = _reservable(lines, "Global")
    sub_bw = _reservable(lines, "Sub")
    state = lines.take(r"MPLS TE Link State:\s+(.+)")
    link = Link(
        address=address,
        local_interface_id=local[1],
        mpls_te_link_state=state[1].split(", "),
    )
    if groups is not None:
        link["srlgs"] = groups
    if descriptors is not None:
        link["descriptors"] = descriptors
    if label:
        link["label_type"] = label[1]
    if bandwidth and bandwidth[1]:
        link["physical_bandwidth_kbps"] = int(bandwidth[1])
    if global_bw:
        link["max_res_global_bw"] = global_bw
    if sub_bw:
        link["max_res_sub_bw"] = sub_bw
    _admission(lines, link)
    return link


def _admission(lines: MplsLines, link: Link) -> None:
    if inbound := lines.accept(r"Inbound Admission:\s+(.+)"):
        link["inbound_admission"] = inbound[1]
    if outbound := lines.accept(r"Outbound Admission:\s+(.+)"):
        link["outbound_admission"] = outbound[1]
    if mtu := lines.accept(rf"Link MTU:\s+IP {NUMBER}, MPLS {NUMBER}"):
        if mtu[1]:
            link["ip_mtu"] = int(mtu[1])
        if mtu[2]:
            link["mpls_mtu"] = int(mtu[2])


@register(OS.CISCO_IOSXE, "show mpls traffic-eng link-management summary")
class ShowMplsTrafficEngLinkManagementSummaryParser(
    BaseParser[
        ShowMplsTrafficEngLinkManagementSummaryResult,
        "ShowMplsTrafficEngLinkManagementSummaryResultWithNulls",
    ]
):
    """Parse MPLS TE flooding, link bandwidth, and admission settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngLinkManagementSummaryResult:
        """Read MPLS TE flooding, link bandwidth, and admission settings."""
        lines = MplsLines(output)
        lines.take("System Information::")
        result = ShowMplsTrafficEngLinkManagementSummaryResult(
            links_count=int(lines.take(r"Links Count:\s+(\d+)")[1]),
            flooding_system=lines.take(r"Flooding System:\s+(.+)")[1],
        )
        if result["links_count"] == 0:
            result["links"] = {}
        while area := lines.accept(r"IGP Area ID::\s+" + IGP_AREA):
            areas = (
                result.setdefault("igps", {})
                .setdefault(area[1], {})
                .setdefault(area[2], {})
            )
            if area[3] in areas:
                raise ValueError(f"Duplicate IGP area: {area[0]}")
            areas[area[3]] = _area(lines)
        while lines.line:
            row = lines.take(rf"Link ID::\s+({INTERFACE_NAME}) \(({IPV4_ADDRESS})\)")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            links = result.setdefault("links", {})
            if name in links:
                raise ValueError(f"Duplicate link: {row[0]}")
            links[name] = _link(lines, row[2])
        return result
