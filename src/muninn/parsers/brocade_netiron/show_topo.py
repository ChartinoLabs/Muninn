"""Parse Brocade NetIron 'show topo' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    blocks,
    cells,
    flag,
    insert,
    lines,
    match,
    ports,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_topo import (
        ShowTopoResultWithNulls,
    )


GroupId = Annotated[str, SchemaDoc("Topology group number.")]


class TopologyGroup(TypedDict):
    """VLAN membership and port assignments of one topology group."""

    hardware_index: NotRequired[int]
    master_vlan: NotRequired[int]
    l2_protocol: NotRequired[str]
    vpls_vlan_exists: NotRequired[bool]
    member_vlans: list[str]
    member_groups: list[str]
    control_ports: list[str]
    free_ports: dict[VlanId, list[str]]


class ShowTopoResult(TypedDict):
    """Topology groups by number."""

    groups: dict[GroupId, TopologyGroup]


def _members(row: str, label: str) -> list[str]:
    value = match(rf"Member {label}\s*:\s*(.+)", row)[1]
    if not populated(value):
        return []
    if not re.fullmatch(r"\d+(?: to \d+)?(?: \d+(?: to \d+)?)*", value):
        raise ValueError(f"Invalid members: {row}")
    return re.findall(r"\d+(?: to \d+)?", value)


def _group(rows: list[str]) -> TopologyGroup:
    if len(rows) < 9:
        raise ValueError(f"Incomplete topology group: {rows}")
    index = match(r"Topo HW Index\s+(\S+)", rows[0])
    match(r"=+", rows[1])
    master = match(r"Master VLAN\s*:\s*(\S+)", rows[2])
    protocol = match(r"L2 Protocol\s*:\s*(\S+)", rows[3])
    exists = match(r"VPLS VLAN exist\s*:\s*(\S+)", rows[4])
    control = match(r"Control Ports\s*:\s*(.+)", rows[7])
    match(r"Free Ports\s*:", rows[8])
    group = TopologyGroup(
        member_vlans=_members(rows[5], "VLAN"),
        member_groups=_members(rows[6], "Group"),
        control_ports=ports(control[1], rows[7]) if populated(control[1]) else [],
        free_ports={},
    )
    keys = ("hardware_index", "master_vlan")
    cast(dict, group).update(
        cells(f"{rows[0]} {rows[2]}", keys, (index[1], master[1]), numbers=keys)
    )
    if populated(exists[1]):
        group["vpls_vlan_exists"] = flag(exists[1], rows[4], "true", "false")
    if populated(protocol[1]):
        group["l2_protocol"] = protocol[1]
    for row in rows[9:]:
        vlan, members = match(r"VLAN:\s*(\d+)\s+-\s+(.+)", row).groups()
        insert(group["free_ports"], vlan, ports(members, row), row)
    return group


@register(OS.BROCADE_NETIRON, "show topo")
class ShowTopoParser(BaseParser[ShowTopoResult, "ShowTopoResultWithNulls"]):
    """Parse 'show topo'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowTopoResult:
        """Parse the output of 'show topo'."""
        groups: dict[str, TopologyGroup] = {}
        for label, rows in blocks(lines(output, cls.command), r"Topology Group (\d+)"):
            insert(groups, label[1], _group(rows), label[0])
        return {"groups": groups}
