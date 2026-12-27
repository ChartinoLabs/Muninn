"""Parse IOS-XE FED IP route and MPLS IPv4 lookup details."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fed_access import fed_lines, table_rows
from ._fed_ifm import entry
from ._fed_route import Adjacency, SdkObject, State, adjacency, sdk_object, state
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ip_route_detail import (
        ShowFedIpRouteDetailResultWithNulls,
    )


class Event(TypedDict):
    """One message in the route or adjacency event log."""

    timestamp: str
    message: str


class Sdk(TypedDict):
    """SDK L3 destination and VRF identifiers."""

    is_host: NotRequired[int]
    l3_dest: NotRequired[str]
    l3_dest_type: str
    l3_dest_oid: NotRequired[str]
    vrf_gid: str
    vrf_oid: str


class Npd(TypedDict):
    """NPD API type and host, subnet, or SDK information."""

    device: str
    lspa_rec: NotRequired[str]
    api_type: NotRequired[str]
    api_type_code: NotRequired[int]
    state: NotRequired[State]
    host_mac: NotRequired[str]
    host_l3port_oid: NotRequired[str]
    subnet_l3port_oid: NotRequired[str]
    sdk: NotRequired[Sdk]


class Lookup(TypedDict):
    """Lookup object and target table."""

    obj_id: str
    table_id: str
    proto: str
    state: NotRequired[State]


class Hardware(TypedDict):
    """NPL destination information."""

    address: str
    vrf_gid: str
    destination_type: str
    destination_id: str
    slice: str
    destination_ip: str
    source_ip: str


class Tunnel(TypedDict):
    """NPD tunnel and next hop identifiers."""

    device: str
    underlay_vrf: str
    overlay_vrf: str
    vxlan_tunnel_gid: str
    vxlan_port_oid: str
    vxlan_nh_oid: str
    vni: str
    sip: str
    dip: str


class EncapAdjacency(TypedDict):
    """Encapsulated adjacency and per-VRF hardware programming."""

    objid: str
    iif_id: str
    encap_type: str
    vrf: str
    link_type: str
    state: NotRequired[State]
    npd: NotRequired[Tunnel]
    sdk_object: NotRequired[SdkObject]
    vrf_gid: NotRequired[str]
    profile_gid: NotRequired[str]
    per_vrf_vni: NotRequired[str]
    events: NotRequired[list[Event]]


class ShowFedIpRouteDetailResult(TypedDict):
    """One IPv4 or IPv6 route and the objects referenced by it."""

    route_id: str
    nobj_type: str
    nobj_id: str
    prefix: str
    table_id: str
    da: NotRequired[int]
    last_act: NotRequired[str]
    last_rc: NotRequired[str]
    state: NotRequired[State]
    npd: NotRequired[Npd]
    sdk_object: NotRequired[SdkObject]
    events: NotRequired[list[Event]]
    hardware: NotRequired[Hardware]
    lookup: NotRequired[Lookup]
    special_ipnexthop_id: NotRequired[str]
    adjacency: NotRequired[Adjacency | EncapAdjacency]


def _events(lines: Lines) -> list[Event]:
    lines.expect("Events Log")
    return [
        Event(timestamp=row[1], message=row[2])
        for row in table_rows(lines, r"\[([^\]]+)\] (.+)")
    ]


def _npd(lines: Lines) -> Npd:
    row = lines.expect(
        rf"NPD: device:(\S+) lspa_rec:(\S+) api_type:(\S+)\(({NUMBER})\)"
    )
    data = entry(
        Npd, "device lspa_rec api_type api_type_code", list(row.groups()), row[0]
    )
    if outcome := state(lines):
        data["state"] = outcome
    if mac := lines.value(r"Mac address of Host:(\S+)"):
        data["host_mac"] = mac
    if host := lines.value(r"Host L3Port OID:(\S+)"):
        data["host_l3port_oid"] = host
    if subnet := lines.value(r"Subnet Present in SDK for L3Port OID:(\S+)"):
        data["subnet_l3port_oid"] = subnet
    if sdk := lines.take(
        rf"SDK: is_host:({NUMBER}) l3_dest:(\S+) l3_dest:(\S+)\(oid=(\S+)\) "
        r"vrf\(gid/oid\):([^/]+)/(\S+)"
    ):
        data["sdk"] = entry(
            Sdk,
            "is_host l3_dest l3_dest_type l3_dest_oid vrf_gid vrf_oid",
            list(sdk.groups()),
            sdk[0],
        )
    return data


def _hardware(lines: Lines) -> Hardware:
    row = lines.expect(r"=+ NPL Hardware Information for (\S+) vrf gid (\d+)=+")
    dest = lines.expect(r"Destination type = (\S+), Destination id = (\S+)")
    path = lines.expect(r"Slice = (\S+) Destination IP = (\S+), Source IP = (\S+)")
    return Hardware(
        address=row[1],
        vrf_gid=row[2],
        destination_type=dest[1],
        destination_id=dest[2],
        slice=path[1],
        destination_ip=path[2],
        source_ip=path[3],
    )


def _tunnel(lines: Lines) -> Tunnel:
    row = lines.expect(
        r"NPD: device:(\S+) underlay_vrf:(\S+) overlay_vrf:(\S+) "
        r"vxlan_tunnel_gid:(\S+) vxlan_port_oid:(\S+) vxlan_nh_oid:(\S+)"
    )
    ips = lines.expect(r"vni:(\S+) SIP:(\S+) DIP:(\S+)")
    return Tunnel(
        device=row[1],
        underlay_vrf=row[2],
        overlay_vrf=row[3],
        vxlan_tunnel_gid=row[4],
        vxlan_port_oid=row[5],
        vxlan_nh_oid=row[6],
        vni=ips[1],
        sip=ips[2],
        dip=ips[3],
    )


def _encap(lines: Lines) -> EncapAdjacency:
    row = lines.expect(
        r"ADJ:objid:(\S+) iif_id:(\S+) encap_type:(\S+) vrf:(\S+) link_type:(\S+)"
    )
    adj = EncapAdjacency(
        objid=row[1], iif_id=row[2], encap_type=row[3], vrf=row[4], link_type=row[5]
    )
    if outcome := state(lines):
        adj["state"] = outcome
    if lines.next_line.startswith("NPD: device:"):
        adj["npd"] = _tunnel(lines)
    if obj := sdk_object(lines):
        adj["sdk_object"] = obj
    if info := lines.take(
        r"=+ NPL Hardware Information for vrf gid (\d+) profile gid (\d+)=+"
    ):
        adj["vrf_gid"], adj["profile_gid"] = info.groups()
        adj["per_vrf_vni"] = lines.expect(r"per-vrf VNI (\S+)")[1]
    if lines.next_line == "Events Log":
        adj["events"] = _events(lines)
    return adj


def _route(lines: Lines) -> ShowFedIpRouteDetailResult:
    common = r":id:(\S+) nobj:\(([^,]+),(\S+)\) (\S+/\d+) "
    keys = "route_id nobj_type nobj_id prefix table_id da"
    if lines.next_line.startswith("IPV6ROUTE_ID"):
        row = lines.expect("IPV6ROUTE_ID" + common + r"table_id:(\d+)")
        details = lines.expect(rf"DA:({NUMBER}) last_act:(\S+) last_rc:(\S+)")
        return entry(
            ShowFedIpRouteDetailResult,
            keys + " last_act last_rc",
            [*row.groups(), *details.groups()],
            row[0],
        )
    row = lines.expect("IPV4ROUTE_ID" + common + rf"tblid:(\d+) DA:({NUMBER})")
    return entry(ShowFedIpRouteDetailResult, keys, list(row.groups()), row[0])


def _parent(lines: Lines, result: ShowFedIpRouteDetailResult) -> None:
    if row := lines.take(r"LOOKUP:obj_id:(\S+) table_id:(\S+) proto:(\S+)"):
        lookup = Lookup(obj_id=row[1], table_id=row[2], proto=row[3])
        if outcome := state(lines):
            lookup["state"] = outcome
        result["lookup"] = lookup
    elif special := lines.value(r"SPECIAL_IPNEXTHOP_ID:obj_id:(\S+)"):
        result["special_ipnexthop_id"] = special
    elif lines.next_line.startswith("ADJ:"):
        result["adjacency"] = (
            _encap(lines) if "encap_type:" in lines.next_line else adjacency(lines)
        )


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip route "
    rf"(?P<ip_add>{IPV4_ADDRESS}(?:/\d+)?)",
    doc_template="show platform software fed switch <switch> ip route <ip-add>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip route "
    rf"(?P<ip_add>{IPV4_ADDRESS}(?:/\d+)?) detail",
    doc_template="show platform software fed switch <switch> ip route <ip-add> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip route vrf "
    rf"(?P<vrf_name>[^\s|]+) (?P<ip_add>{IPV4_ADDRESS}(?:/\d+)?) detail",
    doc_template="show platform software fed switch <switch> ip route vrf "
    "<vrf-name> <ip-add> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipv6 route "
    r"(?P<ip_add>[\da-fA-F:]*:[\da-fA-F:.]+(?:/\d+)?) detail",
    doc_template="show platform software fed switch <switch> ipv6 route <ip-add> "
    "detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipv6 route vrf "
    r"(?P<vrf_name>[^\s|]+) "
    r"(?P<ip_add>[\da-fA-F:]*:[\da-fA-F:.]+(?:/\d+)?) detail",
    doc_template="show platform software fed switch <switch> ipv6 route vrf "
    "<vrf-name> <ip-add> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) mpls ipv4 vrf-name "
    r"(?P<vn_name>[^\s|]+) (?P<ip_address>[^\s|]+)",
    doc_template="show platform software fed switch <switch> mpls ipv4 vrf-name "
    "<vn-name> <ip-address>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) mpls ipv4 vrf-name "
    r"(?P<vn_name>[^\s|]+) (?P<ip_address>[^\s|]+)",
    doc_template="show platform software fed <mode> mpls ipv4 vrf-name <vn-name> "
    "<ip-address>",
)
class ShowFedIpRouteDetailParser(
    BaseParser[ShowFedIpRouteDetailResult, "ShowFedIpRouteDetailResultWithNulls"]
):
    """Parse FED IP route and MPLS IPv4 lookup details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedIpRouteDetailResult:
        """Read IP route and MPLS IPv4 lookup details."""
        lines = fed_lines(output)
        result = _route(lines)
        if outcome := state(lines):
            result["state"] = outcome
        if lines.next_line.startswith("NPD: device:"):
            result["npd"] = _npd(lines)
        if obj := sdk_object(lines):
            result["sdk_object"] = obj
        if lines.next_line == "Events Log":
            result["events"] = _events(lines)
        if lines.next_line.startswith("="):
            result["hardware"] = _hardware(lines)
        _parent(lines, result)
        lines.finish()
        return result
