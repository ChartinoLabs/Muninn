"""Parse Ruckus FastIron 'show topo' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    blocks,
    insert,
    lines,
    match_row,
    number,
    port,
    take,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_topo import ShowTopoResultWithNulls


GroupId = Annotated[str, SchemaDoc("Topology group number.")]


class TopologyGroup(TypedDict):
    """VLAN membership, L2 control protocols, and per-VLAN free ports."""

    master_vlan: NotRequired[int]
    member_vlans: list[str]
    common_control_ports: dict[InterfaceName, str]
    free_ports: NotRequired[dict[VlanId, list[str]]]


class ShowTopoResult(TypedDict):
    """Topology groups by number."""

    topology_groups: dict[GroupId, TopologyGroup]


def _members(rows: list[str]) -> list[str]:
    members: list[str] = []
    if rows and rows[0] == "member-vlan none":
        rows.pop(0)
        return members
    while rows and rows[0].startswith("member-vlan "):
        row = take(rows, r"member-vlan (\d+(?: to \d+)?(?: \d+(?: to \d+)?)*)")
        members.extend(re.findall(r"\d+(?: to \d+)?", row[1]))
    if not members:
        raise ValueError(f"Missing VLAN membership: {rows[:1]}")
    return members


def _group(rows: list[str]) -> TopologyGroup:
    take(rows, "={3,}")
    master = take(rows, r"master-vlan (\S+)")
    members = _members(rows)
    take(rows, r"Common control ports\s+L2 protocol")
    control: dict[str, str] = {}
    while rows and rows[0] != "Per vlan free ports":
        row = take(rows, r"(ethernet \S+)\s+(\S+)")
        insert(control, port(row[1], row[0]), row[2], row[0])
    result = TopologyGroup(member_vlans=members, common_control_ports=control)
    if populated(master[1]):
        result["master_vlan"] = number(master[1], master[0])
    if not rows:
        return result
    take(rows, "Per vlan free ports")
    free: dict[str, list[str]] = {}
    for row in rows:
        interface, vlan = match_row(r"(ethernet \S+)\s+Vlan (\d+)", row).groups()
        name = port(interface, row)
        ports = free.setdefault(vlan, [])
        if name in ports:
            raise ValueError(f"Duplicate free port: {row}")
        ports.append(name)
    result["free_ports"] = free
    return result


@register(OS.RUCKUS_FASTIRON, "show topo")
class ShowTopoParser(BaseParser[ShowTopoResult, "ShowTopoResultWithNulls"]):
    """Parse 'show topo'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowTopoResult:
        """Parse the output of 'show topo'."""
        groups: dict[str, TopologyGroup] = {}
        for header, rows in blocks(lines(output, cls.command), r"Topology Group (\d+)"):
            insert(groups, header[1], _group(rows), header[0])
        return {"topology_groups": groups}
