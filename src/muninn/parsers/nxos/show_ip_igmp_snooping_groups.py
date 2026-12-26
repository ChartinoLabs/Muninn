"""Parse IGMP and MLD snooping groups on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import (
    COUNT,
    DECIMAL,
    blocks,
    fields,
    insert,
    interface,
    lines,
    present,
    table_rows,
)
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, InterfaceName, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_igmp_snooping_groups import (
        ShowIpIgmpSnoopingGroupsResultWithNulls,
    )


class MemberPort(TypedDict, total=False):
    """Port flags and query accounting for a snooping group."""

    gq_missed: int
    cfs: str
    native: str
    esi_mh: str
    reset_count_due_to_cfs: NotRequired[int]


class Group(TypedDict, total=False):
    """Group table columns or detailed group membership."""

    version: str
    type: str
    ports: list[str]
    old_host_timer: str
    last_reporter: str
    group_report_timer: float
    igmpv2_member_ports: dict[InterfaceName, MemberPort]
    igmpv1_v2_member_ports: dict[InterfaceName, MemberPort]
    vpc_peer_link_flag: str
    m2rib_vpc_peer_link_flag: str
    oif: str
    m2rib_oif: str
    evpn_state: str


class Vlan(TypedDict):
    """Snooping groups in one VLAN."""

    groups: dict[GroupAddress, Group]


class ShowIpIgmpSnoopingGroupsResult(TypedDict):
    """Snooping membership by VLAN and group address."""

    vlans: dict[VlanId, Vlan]


_IPV6 = r"[\da-fA-F]*:[\da-fA-F:]+"
_ROW = re.compile(rf"(\d+)\s+(\*/\*|{IPV4_ADDRESS}|{_IPV6})\s+(\S+)\s+(\S+)\s+(.+)")
_VLAN = re.compile(r"IGMP Snooping group membership for vlan (\d+)")
_GROUP = re.compile(rf"Group addr: ({IPV4_ADDRESS})")
_DETAILS = (
    re.compile(
        r"Group ver: (?P<version>\S+) \[old-host-timer: (?P<old_host_timer>.+)\]"
    ),
    re.compile(r"Last reporter: (?P<last_reporter>\S+)"),
    re.compile(r"vPC grp peer-link flag: (?P<vpc_peer_link_flag>\S+)"),
    re.compile(r"M2RIB vPC grp peer-link flag: (?P<m2rib_vpc_peer_link_flag>\S+)"),
    re.compile(r"OIF:(?P<oif>\S+) M2RIB-OIF:(?P<m2rib_oif>\S+)"),
    re.compile(r"EVPN-state: (?P<evpn_state>.+)"),
)
_PORT_HEADERS = {
    "IGMPv2 member ports:": "igmpv2_member_ports",
    "IGMPv1/v2 memb ports:": "igmpv1_v2_member_ports",
}
_PORT = re.compile(
    rf"({INTERFACE_NAME}) \[({COUNT}) GQ missed\], "
    r"cfs:(\S+), native:(\S+) esi-mh:(\S+)"
)


def _member(m: re.Match[str]) -> MemberPort:
    port: MemberPort = {}
    if present(m[2]):
        port["gq_missed"] = int(m[2])
    if present(m[3]):
        port["cfs"] = m[3]
    if present(m[4]):
        port["native"] = m[4]
    if present(m[5]):
        port["esi_mh"] = m[5]
    return port


def _details(rows: list[str]) -> Group:
    entry: dict[str, object] = {}
    ports: dict[str, MemberPort] | None = None
    port = None
    for line in rows:
        if line in _PORT_HEADERS:
            ports = {}
            insert(entry, _PORT_HEADERS[line], ports, line)
            port = None
        elif ports is not None and (m := _PORT.fullmatch(line)):
            port = _member(m)
            insert(ports, interface(m[1]), port, line)
        elif port is not None and (
            m := re.fullmatch(rf"reset count due to cfs: ({COUNT})", line)
        ):
            if present(m[1]):
                port["reset_count_due_to_cfs"] = int(m[1])
            port = None
        elif m := re.fullmatch(rf"Group Report Timer: ({DECIMAL})", line):
            if present(m[1]):
                insert(entry, "group_report_timer", float(m[1]), line)
        elif not fields(entry, line, _DETAILS):
            raise ValueError(f"Invalid snooping group detail: {line}")
    return cast(Group, entry)


def _port_rows(rows: list[str]) -> list[str]:
    result: list[str] = []
    for raw in rows:
        ports = raw.split()
        if result and raw[0].isspace():
            # IGMP can leave the version column blank, so a bare interface
            # continuation must work before table_rows restores empty cells.
            if INTERFACE_NAME_RE.fullmatch(ports[0]):
                result[-1] += " " + raw.strip()
                continue
            # MLD repeats the type on a wrapped port list, even when
            # the preceding version column is blank.
            if len(ports) > 1 and re.search(
                rf"\s{re.escape(ports[0])}(?:\s+{INTERFACE_NAME})+$", result[-1]
            ):
                result[-1] += " " + " ".join(ports[1:])
                continue
        # The IPv6 address can fill the whole column up to the version.
        result.append(re.sub(rf"^(\d+\s+{_IPV6})(v\d+\s)", r"\1 \2", raw.strip()))
    return result


def _table(rows: list[str]) -> dict[str, Vlan]:
    vlans: dict[str, Vlan] = {}
    legend = "Type: S - Static, D - Dynamic, R - Router port, F - Fabricpath core port"
    columns = ("Vlan", "Group Address", "Ver", "Type", "Port list")
    for line in table_rows(
        _port_rows(rows),
        columns,
        legend,
        rf"(?!v\d+\s){INTERFACE_NAME}(?:\s+{INTERFACE_NAME})*(?!\S)|\S+",
    ):
        if not (m := _ROW.fullmatch(line)):
            raise ValueError(f"Invalid snooping group row: {line}")
        vlan = vlans.setdefault(m[1], {"groups": {}})
        group: Group = {}
        if present(m[4]):
            group["type"] = m[4]
        if present(m[5]):
            if not all(INTERFACE_NAME_RE.fullmatch(port) for port in m[5].split()):
                raise ValueError(f"Invalid snooping group ports: {line}")
            group["ports"] = [interface(port) for port in m[5].split()]
        if present(m[3]):
            group["version"] = m[3]
        insert(vlan["groups"], m[2], group, line)
    return vlans


@register(OS.CISCO_NXOS, "show ipv6 mld snooping groups")
@register(
    OS.CISCO_NXOS,
    r"show ip igmp snooping groups(?: vlan (?P<vlan>\d+)(?: detail)?)?",
    doc_template="show ip igmp snooping groups [vlan <vlan> [detail]]",
)
class ShowIpIgmpSnoopingGroupsParser(
    BaseParser[
        ShowIpIgmpSnoopingGroupsResult, "ShowIpIgmpSnoopingGroupsResultWithNulls"
    ]
):
    """Parse IGMP and MLD snooping groups on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSnoopingGroupsResult:
        """Parse IGMP and MLD snooping groups output."""
        rows = list(lines(output))
        vlans: dict[str, Vlan] = {}
        if rows and _VLAN.fullmatch(rows[0].strip()):
            for header, body in blocks(map(str.strip, rows), _VLAN):
                vlan: Vlan = {"groups": {}}
                insert(vlans, header[1], vlan, header[0])
                for group, details in blocks(body, _GROUP):
                    insert(vlan["groups"], group[1], _details(details), group[0])
        else:
            vlans = _table(rows)
        if not any(v["groups"] for v in vlans.values()):
            raise ValueError("No IGMP snooping groups")
        return {"vlans": vlans}
