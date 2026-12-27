"""Parse IOS-XE FED IGMP and MLD snooping VLANs."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_mcast import COOKIE, Asic, asic_sections, unique_label
from muninn.parsers.iosxe._fed_mcast_snooping import Port, snooping_fields
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    blocks,
    cli_lines,
)
from muninn.parsers.iosxe._multicast import read_fields
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_snooping_vlan import (
        ShowPlatformSoftwareFedSnoopingVlanResultWithNulls,
    )


class Hardware(TypedDict, total=False):
    """Hardware VLAN multicast group and state."""

    hw_vlan_mcid_oid: str
    cookie_urid: str
    multicast_state: str


class Vlan(TypedDict, total=False):
    """Snooping settings, port queues, and forwarding objects."""

    snoop_state: str
    stp_tcn_state: str
    flood_mode: str
    ios_flood_mode: str
    pim_state: str
    evpn_proxy: str
    secondary_vlan: bool
    vlan_urid: str
    fset_urid: str
    fset_hash: str
    fset_aux_urid: str
    dependent_users_count: int
    mrouter_ports_count: int
    mrouter_ports: list[str]
    mrouter_ports_details: dict[InterfaceName, Port]
    flood_ports: list[str]
    gid: str
    mcid: str
    mcid_by_asic: dict[Asic, str]
    hw_info: dict[Asic, Hardware]
    remote_port_count: int
    group_dependency_count: int
    mcast_state: str
    igmpsn_enabled: str
    mldsn_enabled: str
    pimsn_enabled: str
    oper_state: str
    stp_tcn_flood: str
    routing_enabled: str
    pim_enabled: str
    pvlan: bool
    in_retry: str
    cck_epoch: str
    iosd_flood_mode: str
    evpn_proxy_enabled: str
    l3mcast_adj: str
    mrouter_portq: list[str]
    mrouter_portq_details: dict[InterfaceName, Port]
    flood_portq: list[str]
    rep_ri_handle: str


class ShowPlatformSoftwareFedSnoopingVlanResult(TypedDict, total=False):
    """VLANs grouped by address family when the heading specifies one."""

    address_families: dict[AddressFamily, dict[VlanId, Vlan]]
    vlans: dict[VlanId, Vlan]


_HEADER = r"\((\S+), vlan:\s*(\d+)\)|Vlan:?\s+(\d+)"
_LABELS = {
    "Snoop State": "snoop_state",
    "STP TCN State": "stp_tcn_state",
    "Flood Mode": "flood_mode",
    "IOS Flood Mode": "ios_flood_mode",
    "Pim state": "pim_state",
    "Evpn Proxy": "evpn_proxy",
    "Secondary Vlan": "secondary_vlan",
    "Vlan Urid": "vlan_urid",
    "Fset Urid": "fset_urid",
    "Fset Aux Urid": "fset_aux_urid",
    "Dependant users count": "dependent_users_count",
    "Gid": "gid",
    "GID": "gid",
    "Mcid": "mcid",
    "MCID": "mcid",
    "Remote port count": "remote_port_count",
    "Group dependency Count": "group_dependency_count",
    "Mcast State": "mcast_state",
    "IGMPSN Enabled": "igmpsn_enabled",
    "MLDSN Enabled": "mldsn_enabled",
    "PIMSN Enabled": "pimsn_enabled",
    "Oper State": "oper_state",
    "STP TCN Flood": "stp_tcn_flood",
    "Routing Enabled": "routing_enabled",
    "PIM Enabled": "pim_enabled",
    "PVLAN": "pvlan",
    "In Retry": "in_retry",
    "CCK Epoch": "cck_epoch",
    "IOSD Flood Mode": "iosd_flood_mode",
    "EVPN Proxy Enabled": "evpn_proxy_enabled",
    "L3mcast Adj": "l3mcast_adj",
    "REP RI handle": "rep_ri_handle",
}
_NUMBERS = {"dependent_users_count", "remote_port_count", "group_dependency_count"}
_PORTS = {
    "Mrouter ports": "mrouter_ports",
    "Flood ports": "flood_ports",
    "Mrouter PortQ": "mrouter_portq",
    "Flood PortQ": "flood_portq",
}


def _hardware(rows: list[str]) -> Hardware:
    fields: dict[str, object] = {}
    patterns = (
        rf"Hw Vlan Mcid Oid\s*:\s*(?P<hw_vlan_mcid_oid>{CELL})" + COOKIE,
        r"Multicast state\s*:\s*(?P<multicast_state>.+)",
    )
    seen: set[str] = set()
    for line in rows:
        unique_label(line, seen)
        read_fields(fields, line, patterns, set())
    return cast(Hardware, fields)


def _vlan(rows: list[str]) -> Vlan:
    rows, sections = asic_sections(rows, "Hw Info ASIC", _hardware)
    fields = snooping_fields(rows, _LABELS, _NUMBERS, _PORTS)
    if sections:
        fields["hw_info"] = sections
    return cast(Vlan, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip igmp "
    r"snooping vlan (?P<vlan>\d+)",
    doc_template=(
        "show platform software fed switch <switch> ip igmp snooping vlan <vlan>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip igmp snooping "
    r"vlan (?P<vlan>\d+)",
    doc_template="show platform software fed <mode> ip igmp snooping vlan <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip igmp "
    r"snooping vlan (?P<vlan>\d+) detail",
    doc_template=(
        "show platform software fed switch <switch> ip igmp snooping vlan <vlan> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip igmp snooping "
    r"vlan (?P<vlan>\d+) detail",
    doc_template=(
        "show platform software fed <mode> ip igmp snooping vlan <vlan> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipv6 mld "
    r"snooping vlan (?P<vlan>\d+)",
    doc_template=(
        "show platform software fed switch <switch> ipv6 mld snooping vlan <vlan>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ipv6 mld "
    r"snooping vlan (?P<vlan>\d+)",
    doc_template="show platform software fed <mode> ipv6 mld snooping vlan <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipv6 mld "
    r"snooping vlan (?P<vlan>\d+) detail",
    doc_template=(
        "show platform software fed switch <switch> ipv6 mld snooping vlan "
        "<vlan> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ipv6 mld "
    r"snooping vlan (?P<vlan>\d+) detail",
    doc_template=(
        "show platform software fed <mode> ipv6 mld snooping vlan <vlan> detail"
    ),
)
class ShowPlatformSoftwareFedSnoopingVlanParser(
    BaseParser[
        ShowPlatformSoftwareFedSnoopingVlanResult,
        "ShowPlatformSoftwareFedSnoopingVlanResultWithNulls",
    ]
):
    """Read FED IGMP and MLD snooping VLANs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSnoopingVlanResult:
        """Parse IGMP and MLD snooping VLANs."""
        result = ShowPlatformSoftwareFedSnoopingVlanResult()
        for header, body in blocks(cli_lines(output), _HEADER):
            if header[1]:
                vlans = result.setdefault("address_families", {}).setdefault(
                    header[1], {}
                )
            else:
                vlans = result.setdefault("vlans", {})
            add(vlans, header[2] or header[3], _vlan(body), header[0])
        if not result:
            raise ValueError("Missing snooping VLAN")
        return result
