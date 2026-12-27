"""Parse IOS-XE FED IGMP and MLD snooping groups."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_mcast import (
    COOKIE,
    Asic,
    asic_ids,
    asic_sections,
    unique_label,
)
from muninn.parsers.iosxe._fed_mcast_snooping import Port, snooping_fields
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    blocks,
    cli_lines,
    counter_value,
)
from muninn.parsers.iosxe._multicast import read_fields
from muninn.registry import register
from muninn.schema import GroupAddress, InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_snooping_groups import (
        ShowPlatformSoftwareFedSnoopingGroupsResultWithNulls,
    )


McidIndex = Annotated[str, SchemaDoc("Hardware MCID OID index.")]


class Hardware(TypedDict, total=False):
    """Group hardware objects and cookie."""

    hw_mcid_oid: str
    hw_mcid_oid_by_index: dict[McidIndex, str]
    cookie_urid: str


class Group(TypedDict, total=False):
    """Membership, forwarding references, and hardware programming."""

    member_ports_count: int
    member_ports: list[str]
    member_ports_details: dict[InterfaceName, Port]
    dependent_users_count: int
    group_urid: str
    fset_urid: str
    fset_hash: str
    fset_aux_urid: str
    layer_3_stub_entry: bool
    group_flags: str
    ec_seed: int
    gid: str
    mcid_by_asic: dict[Asic, str]
    hw_group_entry: dict[Asic, Hardware]
    cck_epoch: int
    failure_flags: str
    di_handle: str
    rep_ri_handle: str
    si_handle: str
    htm_handle: str


class ShowPlatformSoftwareFedSnoopingGroupsResult(TypedDict):
    """Group entries by VLAN and multicast address, with the printed table count."""

    number_of_group_entries: NotRequired[int]
    vlans: dict[VlanId, dict[GroupAddress, Group]]


_HEADER = r"\(Vlan:\s*(\d+),\s*([^\s)]+)\)|Vlan:\s*(\d+)\s+Group:\s*(\S+)"
_LABELS = {
    "Dependent Users Count": "dependent_users_count",
    "Group Urid": "group_urid",
    "Fset Aux Urid": "fset_aux_urid",
    "Layer 3 Stub Entry": "layer_3_stub_entry",
    "Group Flags": "group_flags",
    "Ec seed": "ec_seed",
    "Gid": "gid",
    "CCK_epoch": "cck_epoch",
    "Failure Flags": "failure_flags",
    "DI handle": "di_handle",
    "REP RI handle": "rep_ri_handle",
    "SI handle": "si_handle",
    "HTM handle": "htm_handle",
}


def _hardware(rows: list[str]) -> Hardware:
    fields: dict = {}
    seen: set[str] = set()
    for line in rows:
        unique_label(line, seen)
        if match := re.fullmatch(rf"Hw Mcid Oid\[(\d+)\]\s*:\s*({CELL})", line):
            asic_ids(fields, "hw_mcid_oid_by_index", match)
        else:
            read_fields(
                fields,
                line,
                (rf"Hw Mcid Oid\s*:\s*(?P<hw_mcid_oid>{CELL})" + COOKIE,),
                set(),
            )
    return cast(Hardware, fields)


def _group(rows: list[str]) -> Group:
    rows, sections = asic_sections(rows, "Hw Group Entry Asic", _hardware)
    fields = snooping_fields(
        rows,
        _LABELS,
        {"dependent_users_count", "cck_epoch", "ec_seed"},
        {"Member ports": "member_ports"},
    )
    if sections:
        fields["hw_group_entry"] = sections
    return cast(Group, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip igmp "
    r"snooping groups vlan (?P<vlan>\d+)",
    doc_template=(
        "show platform software fed switch <switch> ip igmp snooping groups vlan <vlan>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip igmp snooping "
    r"groups vlan (?P<vlan>\d+)",
    doc_template=(
        "show platform software fed <mode> ip igmp snooping groups vlan <vlan>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip igmp "
    r"snooping group",
    doc_template="show platform software fed switch <switch> ip igmp snooping group",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?=ip igmp |ipv6 mld )(?P<ip_type>ip|ipv6) (?P<snooping_type>igmp|mld) "
    r"snooping groups vlan (?P<vlan>\d+) (?P<group>[^\s|]+) detail",
    doc_template=(
        "show platform software fed switch <switch> <ip-type> <snooping-type> "
        "snooping groups vlan <vlan> <group> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipv6 mld "
    r"snooping groups vlan (?P<vlan>\d+)",
    doc_template=(
        "show platform software fed switch <switch> ipv6 mld snooping groups "
        "vlan <vlan>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ipv6 mld "
    r"snooping groups vlan (?P<vlan>\d+)",
    doc_template=(
        "show platform software fed <mode> ipv6 mld snooping groups vlan <vlan>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipv6 mld "
    r"snooping group",
    doc_template="show platform software fed switch <switch> ipv6 mld snooping group",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip igmp "
    r"snooping group vlan (?P<vlan>\d+) "
    r"(?P<group>[^\s|]+)",
    doc_template=(
        "show platform software fed switch <switch> ip igmp snooping group "
        "vlan <vlan> <group>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip igmp "
    r"snooping group vlan (?P<vlan>\d+) "
    r"(?P<group>[^\s|]+) detail",
    doc_template=(
        "show platform software fed switch <switch> ip igmp snooping group "
        "vlan <vlan> <group> detail"
    ),
)
class ShowPlatformSoftwareFedSnoopingGroupsParser(
    BaseParser[
        ShowPlatformSoftwareFedSnoopingGroupsResult,
        "ShowPlatformSoftwareFedSnoopingGroupsResultWithNulls",
    ]
):
    """Read FED IGMP and MLD snooping groups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSnoopingGroupsResult:
        """Parse IGMP and MLD snooping groups."""
        rows = cli_lines(output)
        result = ShowPlatformSoftwareFedSnoopingGroupsResult(vlans={})
        if rows and (
            total := re.fullmatch(r"Number of Group entries:\s*(.+)", rows[0])
        ):
            rows.pop(0)
            if (count := counter_value(total[1], total[0])) is not None:
                result["number_of_group_entries"] = count
        for header, body in blocks(rows, _HEADER):
            vlan = header[1] or header[3]
            group = header[2] or header[4]
            add(result["vlans"].setdefault(vlan, {}), group, _group(body), header[0])
        if not result["vlans"] and result.get("number_of_group_entries") != 0:
            raise ValueError("Missing snooping group entries")
        return result
